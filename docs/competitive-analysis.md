# Competitive Analysis & Feature Gap Assessment

**Scope & baseline:** Grounded in the rCIAM codebase through Unified Authenticators Phase 7 and database migration `0012_unified_authenticators_and_audit.sql` (December 2026). See [README.md](../README.md) and [PROGRESS.md](../PROGRESS.md) for current implementation status.

> **Disclaimer:** Competitor capabilities reflect publicly documented feature sets as of late 2026 and vary across commercial tiers, plugins, and self-hosted vs. SaaS editions. Validate specific licensing or add-on terms during formal procurement evaluations.

---

## 1. Executive Positioning

rCIAM is a pure-Rust, MIT-licensed, multi-tenant Customer Identity and Access Management (CIAM) platform designed around Hexagonal Architecture ([README.md](../README.md)). Rather than cloning a minimal login wrapper, its core design combines **PingFederate-inspired policy and contract engineering** (composable token contracts with inheritance and CEL, hierarchical authentication flow trees, dry-run federation diagnostics, transient federated sessions) with **modern OAuth 2.1 / Agentic Identity** and **post-quantum cryptography** in a single low-footprint binary.

- **Where rCIAM already leads or rivals incumbents:** Agentic and non-human identity (multi-hop RFC 8693 OBO delegation, CIMD, RFC 9728, MCP server, CLI), production-wired post-quantum cryptography (`ML-DSA`, `ML-KEM`), strict NIST SP 800-63B-4 authenticator hygiene (WebAuthn Level 3, MDS3, Signal API, explicit AAL modeling), tamper-evident hash-chained audit logs, automated `client_secret` rotation with overlapping grace periods and HMAC webhooks, and an unencumbered MIT license.
- **Where rCIAM trails incumbents:** Several table-stakes production, CIAM, and enterprise expectations—most notably **OP-side Single Logout**, **persistent per-user lockout and distributed rate limiting**, **Prometheus/OpenTelemetry observability**, **general-purpose event webhooks**, **SAML 2.0 IdP mode**, **SCIM 2.0**, **B2B Organizations**, **first-class RBAC**, **persistent federated account linking**, and **official SDKs / Terraform**.

---

## 2. Competitive Feature Matrix

> **Legend:** **Full** = native, first-class capability · **Partial** = limited scope, requires custom scripts/hooks, or missing major sub-features · **No** = not implemented · **Add-on** = paid tier, separate product, or third-party plugin

| Capability | **rCIAM** | **PingFederate** | **Keycloak** | **FusionAuth** | **Ory** *(Hydra + Kratos + Keto)* | **Auth0** *(Okta CIC)* | **Okta** *(Workforce / CIAM)* |
|---|---|---|---|---|---|---|---|
| **License & Runtime** | **MIT** · Rust (single server + BFF/MCP/CLI) | Commercial · Java/JVM | Apache 2.0 · Java/Quarkus | Proprietary (free tier) · Java | Apache 2.0 + SaaS · Go (multi-service) | Commercial SaaS | Commercial SaaS |
| **OAuth 2.0 / 2.1 Core** *(Auth Code+PKCE, CC, Device, Refresh, Introspect, Revoke)* | **Full** | **Full** | **Full** | **Full** | **Full** | **Full** | **Full** |
| **Modern OAuth 2.1** *(PAR, DPoP, RFC 8707 Resource Indicators, RFC 9728)* | **Full** *(all 4 native)* | **Full** *(no 9728)* | **Full** *(no 9728)* | Partial *(limited DPoP/PAR)* | Partial *(no DPoP/9728)* | Partial *(DPoP/PAR)* | **Full** *(DPoP/PAR)* |
| **FAPI 2.0 / Regulated** *(mTLS RFC 8705, JAR, JARM, CIBA, RAR, Pairwise `sub`)* | **No** *(PAR+DPoP only; public `sub` only)* | **Full** | **Full** | Partial | Partial *(pairwise `sub`, limited FAPI)* | Partial *(mTLS/PAR/CIBA)* | Partial *(DPoP/PAR/CIBA)* |
| **Agentic / Non-Human Identity** *(RFC 8693 OBO chains, CIMD, DCR, MCP, CLI)* | **Full** *(market-leading)* | Partial *(Token Exchange, DCR)* | Partial *(Token Exchange, DCR)* | Partial | Partial *(DCR)* | Partial *(Auth for GenAI add-on)* | Partial *(Cross-App Access)* |
| **Post-Quantum Crypto** *(`ML-DSA-44/65/87`, `ML-KEM-512/768/1024`)* | **Full** *(pure RustCrypto)* | No | Experimental | No | No | No | No |
| **OIDC Single Logout** *(OP-side RP-Initiated, Back/Front-Channel)* | **No** *(inbound RP-side only)* | **Full** | **Full** | **Full** | **Full** | **Full** | **Full** |
| **SAML 2.0** | **SP + RFC 7522 Bearer only** *(no SAML IdP)* | **Full** *(IdP + SP + WS-Fed)* | **Full** *(IdP + SP)* | **Full** *(IdP + SP)* | Partial *(SAML via Polis/add-on)* | **Full** *(IdP + SP)* | **Full** *(IdP + SP)* |
| **Auth Methods & MFA** | Password, Passkeys/WebAuthn L3 (MDS3 + Signal), TOTP, Email OTP (AAL1), Recovery Codes | Password, WebAuthn, PingID Push/SMS/TOTP, X.509, Kerberos | Password, WebAuthn, TOTP, Recovery *(SMS/Email via SPI)* | Password, WebAuthn, TOTP, SMS, Email, Magic Links | Password, WebAuthn, TOTP, Code/Magic, Lookup Secrets | Password, Passkeys, TOTP, SMS, Push (Guardian), Magic Links | Password, Passkeys, Okta Verify Push/FastPass, TOTP, SMS/Voice |
| **Social Login Connectors** | Partial *(generic OIDC only; no OAuth2-only/Apple/GitHub presets)* | Partial *(Integration Kits)* | **Full** *(20+ built-in)* | **Full** *(15+ built-in)* | **Full** *(OIDC + presets)* | **Full** *(40+ Marketplace)* | **Full** *(built-in + catalog)* |
| **Auth Flow Orchestration** | **Full** *(tree engine, CEL, JS, REST steps, per-store)* | **Full** *(Policy Trees + DaVinci)* | **Full** *(Execution Flows)* | Partial *(Lambdas; less visual)* | Partial *(Webhooks/Actions)* | **Full** *(Actions + Forms)* | **Full** *(Auth Policies + Workflows)* |
| **Token Customization / Contracts** | **Full** *(Token Contracts + inheritance + CEL + JS + REST + dry-run)* | **Full** *(ATMs + OGNL + Contracts)* | **Full** *(Protocol Mappers + JS)* | **Full** *(JS Lambdas)* | Partial *(Webhooks)* | **Full** *(JS Actions)* | **Full** *(EL + Inline Hooks)* |
| **Pluggable User Stores** | **Full** *(Local PG, LDAP w/ `memberOf` & JIT, External PG)* | **Full** *(LDAP, JDBC, REST, Custom)* | **Full** *(LDAP/AD, Kerberos, User Storage SPI)* | Partial *(Connectors — add-on)* | No *(Kratos store + migration)* | **Full** *(Custom DB scripts, LDAP connector)* | **Full** *(AD/LDAP agents, Universal Directory)* |
| **Federated Account Linking** | **No** *(OIDC/SAML = transient sessions only)* | Partial *(account linking DB)* | **Full** | **Full** | **Full** | **Full** *(via Actions/API)* | **Full** |
| **SCIM 2.0 Provisioning** | **No** | **Full** *(inbound + outbound)* | Partial *(community plugins)* | **Full** *(add-on)* | No | **Full** *(Enterprise)* | **Full** *(inbound + outbound)* |
| **Multi-Tenancy & B2B Orgs** | **Hard Multi-Tenancy** *(no sub-tenant B2B Orgs)* | Virtual Hosts / Connections | Realms + **Organizations** | Tenants + **Entities** | Multi-project *(SaaS)* | Tenants + **Organizations** | Orgs + Multi-Org |
| **Authorization** *(RBAC / ABAC / ReBAC)* | **Partial** *(Groups, Scopes, Tags, Client Assignments; RBAC stubbed)* | Partial *(PingAuthorize add-on)* | **Full** *(Roles, UMA 2.0, Fine-Grained Authz)* | **Full** *(App Roles, Entities)* | **Full** *(Ory Keto / Zanzibar)* | **Full** *(RBAC + Auth0 FGA)* | **Full** *(Groups/Roles + OIG)* |
| **Threat & Fraud Protection** | **Partial** *(CAPTCHA/bot on signup, per-node IP RL, per-flow failed count)* | **Full** *(PingOne Protect add-on)* | Partial *(brute-force lockout, HIBP plugin)* | **Full** *(Threat Detection — add-on)* | Partial *(rate limits, HIBP)* | **Full** *(Attack Protection, Breached PW, Bot)* | **Full** *(ThreatInsight, Behavior Detection)* |
| **Key Custody, Compliance & Audit** | AES-256-GCM envelope enc, OpenBao Helm, **hash-chained PG audit + Valkey Streams**; *no HSM/KMS, no FIPS, no OIDF cert yet* | **HSM/PKCS#11, FIPS, OIDF/FAPI Certified** | **HSM/PKCS#11, FIPS mode, OIDF/FAPI Certified** | Cloud KMS *(add-on)*, SOC2 | Cloud KMS *(SaaS)*, OIDF Certified | SOC2/ISO/HIPAA/FedRAMP, OIDF Certified | SOC2/ISO/HIPAA/FedRAMP, OIDF Certified |
| **Observability, Events & Ecosystem** | Structured logs, secret-rotation webhooks, OpenAPI 3.1, CLI, MCP, Helm; *no Prometheus/OTel, no general webhooks, no SDKs/Terraform* | Audit logs, SIEM, JMX/Prometheus, Terraform | Audit events, Prometheus/OTel, Event Listeners, Operator, **Terraform** | **Rich Event Webhooks**, Prometheus, **15+ SDKs**, **Terraform** | OTel/Prometheus, Webhooks, **SDKs**, CLI, Helm | Log Streams, Webhooks, **20+ SDKs**, **Terraform**, Marketplace | System Log API, Event Hooks, SIEM, **SDKs**, **Terraform**, OIN |

### Adjacent Open-Source Benchmarks

Beyond the primary comparison set above, three newer open-source CIAM products are worth tracking as direct architectural peers:

- **ZITADEL** (Go): Strong B2B Organizations, event-sourced audit trail, and Actions/OIDC ergonomics.
- **Authentik** (Python/Go): Visual flow editor, native SAML 2.0 IdP, and built-in SCIM 2.0 provisioning.
- **Logto** (TypeScript): Developer-friendly B2B Organizations, RBAC, and broad quickstart SDK coverage.

---

## 3. Where rCIAM Differentiates

1. **AI / Agentic Identity First-Class:** Native RFC 8693 Token Exchange with multi-hop `act` claim nesting, configurable `max_delegation_depth`, mandatory scope downscoping, per-client OBO policies ([agentic-flows.md](agentic-flows.md)), Client ID Metadata Documents (CIMD) with DNS/IP SSRF pinning, RFC 9728 Protected Resource Metadata ([oauth.md](oauth.md)), plus first-party `rciam-mcp` ([mcp.md](mcp.md)) and `rciam` CLI ([cli.md](cli.md)) tooling. Most incumbents still treat agent delegation as an add-on or roadmap item.
2. **Post-Quantum Cryptography Ready Today:** Pure-Rust `ML-DSA-44/65/87` for JWT signing and DPoP proofs alongside `ML-KEM-512/768/1024` + `A256GCM` JWE encryption ([oauth.md](oauth.md)).
3. **PingFederate-Style Token Contracts & Dry-Run Diagnostics in MIT Open Source:** Composable `TokenContract` resources with single-level inheritance, a zero-dependency CEL compiler/type-checker ([cel.rs](../crates/application/src/cel.rs)), QuickJS/REST hooks ([token-contracts.md](token-contracts.md)), and live OIDC/SAML federation dry-run inspection ([federation.rs](../crates/domain/src/models/federation.rs)) eliminate the JVM heap and commercial license typically required for this level of claim control.
4. **Strict NIST SP 800-63B-4 Authenticator Discipline & Tamper-Evident Audit:** Explicit AAL1/AAL2/AAL3 modeling (rejecting Email OTP alone as strong MFA on self-registration), WebAuthn Level 3 with fail-closed MDS3/AAGUID verification and Signal API hints, and per-tenant SHA-256 hash-chained audit events in PostgreSQL paired with Valkey Streams ([audit-events.md](audit-events.md), [authenticator-runbook.md](authenticator-runbook.md)).
5. **Automated `client_secret` Rotation:** Built-in 30–365 day rotation schedules, overlapping previous-secret grace periods, and timestamp-bound HMAC-SHA256 webhook delivery ([client.rs](../crates/domain/src/models/client.rs), [webhook.rs](../crates/adapters-outbound/src/webhook.rs)).
6. **Operational Footprint & Licensing:** Single compiled Rust binary backed by PostgreSQL (and optional Valkey) under the MIT License—avoiding JVM overhead and multi-service assembly complexity.

---

## 4. Critical Feature Gaps (Prioritized)

### P0 — Production & Security Blockers

1. **OP-Side Single Logout (OIDC RP-Initiated, Back-Channel, and Front-Channel Logout)**
   - *Current state:* rCIAM implements *inbound* upstream logout as an RP/SP (`/federation/oidc/{idp_slug}/{backchannel,frontchannel}-logout` and `/federation/saml/{idp_slug}/slo` in [router.rs](../crates/adapters-inbound/src/router.rs)), plus local `/auth/logout`. As an OpenID Provider it does not yet advertise or implement `end_session_endpoint` or outbound logout fan-out to downstream clients (commented out under `# Future profiles` in [plans.txt](../tests/conformance/plans.txt)).
   - *Impact:* Standard OIDC libraries (`oidc-client-ts`, Auth.js, Spring Security, ASP.NET) rely on `end_session_endpoint`; without OP logout, signing out leaves downstream application sessions active.

2. **Persistent Per-User Account Lockout, Breached-Password Screening & Distributed HTTP Rate Limiting**
   - *Current state:* Password failure tracking lives on ephemeral `AuthFlowSession` records (`failed_attempts` in [auth_flow_engine.rs](../crates/application/src/auth_flow_engine.rs)) rather than persistently on `users`. General HTTP rate limiting ([rate_limit.rs](../crates/adapters-inbound/src/rate_limit.rs)) is an in-memory per-node `RwLock<HashMap<...>>` (even though Email OTP already uses a cluster-aware `ValkeyOtpRateLimitStore`). There is no HIBP/breached-password check on signup or password change.
   - *Impact:* In multi-replica HA deployments, attackers can bypass per-flow counters by initiating new flow sessions and multiply IP limits by replica count.

3. **Native Observability (Prometheus `/metrics` & OpenTelemetry OTLP)**
   - *Current state:* Metrics are emitted only as structured `tracing` events (`rciam::metrics`); there is no Prometheus exporter or OpenTelemetry OTLP tracing pipeline in the workspace.
   - *Impact:* SRE and platform teams running an identity provider on the critical path expect scrapeable `/metrics` (token latency histograms, grant error rates, SQLx pool saturation, cache hit ratios, federation errors) and distributed traces across BFF → server → PostgreSQL / Valkey / upstream IdPs.

4. **Independent Security Audit, Expanded OIDF Certification & Live Staging Validation**
   - *Current state:* [README.md](../README.md) transparently flags rCIAM as experimental. [plans.txt](../tests/conformance/plans.txt) runs only `oidcc-config` and static-client `oidcc-basic` plans. [PROGRESS.md](../PROGRESS.md) notes that live PostgreSQL `0012` migration/rollback execution, Valkey/Mailpit end-to-end runs, OTP load tests, and the manual cross-platform WebAuthn matrix remain pending a live staging environment.
   - *Impact:* Identity software is adopted on trust. Full OIDF certification (Basic, Dynamic, Logout, FAPI) and an independent penetration test / threat model are primary adoption gates.

### P1 — High-Impact CIAM & Enterprise Adoption Gaps

5. **General-Purpose Event Webhooks**
   - *Current state:* Outbound webhooks exist only for `client_secret` rotation ([webhook.rs](../crates/adapters-outbound/src/webhook.rs)); general lifecycle events go to PostgreSQL and Valkey Streams ([audit.rs](../crates/domain/src/ports/audit.rs)).
   - *Impact:* CIAM teams expect HMAC-signed, retryable HTTP webhooks with dead-lettering for `user.*`, `login.*`, `mfa.*`, and `session.*` events to drive CRM, billing, and onboarding workflows without deploying a Valkey consumer.

6. **SAML 2.0 Identity Provider (IdP) Mode**
   - *Current state:* rCIAM implements SAML 2.0 **SP** federation (with pure-Rust XML-DSig in [xmldsig.rs](../crates/adapters-outbound/src/federation/xmldsig.rs)) and RFC 7522 `saml2-bearer`, but has no SAML 2.0 IdP endpoints (metadata, SSO, SLO, signed assertions).
   - *Impact:* Enterprise customers regularly integrate legacy portals, SaaS support hubs, and partner apps that only speak SAML 2.0.

7. **SCIM 2.0 Provisioning (Inbound & Outbound)**
   - *Current state:* Not implemented.
   - *Impact:* While pluggable LDAP and external PostgreSQL user stores ([user-stores.md](user-stores.md)) cover legacy directories, modern B2B SaaS customers expect automated seat provisioning and immediate deprovisioning from Entra ID, Okta, and Google Workspace via SCIM 2.0.

8. **B2B Organizations (Sub-Tenant Model) & Home-Realm Discovery (HRD)**
   - *Current state:* rCIAM provides strong hard multi-tenancy (isolated issuers, keys, clients, users) plus Groups and Tags, but no sub-tenant **Organization** construct inside a single tenant.
   - *Impact:* B2B SaaS products typically prefer one tenant/issuer with thousands of Organizations, per-org membership/roles, email-domain HRD routing to enterprise IdPs, invitations, and an `org_id` claim rather than provisioning thousands of separate issuers.

9. **First-Class RBAC (Roles & Permissions) & Persistent Federated Account Linking**
   - *Current state:* `SecurityPolicy.all_permissions` is documented as a future RBAC extension point ([security.md](security.md)); there is no first-class Roles/Permissions catalog. Upstream OIDC/SAML federation uses transient sessions only ([user-stores.md](user-stores.md)), with no optional JIT provisioning or multi-IdP account linking.
   - *Impact:* Consumer apps need users to link Google, Apple, and local Passkey logins into a single canonical identity, and application teams expect built-in Role → Permission mapping without hand-authoring CEL/JS rules.

10. **Consumer CIAM Channels, Social Presets, Full UI i18n & Privacy/GDPR Self-Service**
    - *Current state:* No SMS/Voice/WhatsApp OTP or click-through passwordless magic links; no pre-built social presets for non-OIDC/quirky providers (e.g., GitHub OAuth2, Apple Sign-In `form_post` + ES256 `client_secret` JWT); Email OTP templates localize `en`/`es`/`fr`, but full hosted-UI locale bundles and GDPR self-service (erasure, data export, ToS versioning, consent management UI) are not yet implemented.
    - *Impact:* Directly affects conversion rates, developer onboarding speed, and EU/regional compliance for consumer-facing deployments.

### P2 — Regulated Industry, Financial-Grade & Ecosystem Gaps

11. **FAPI 2.0 & Financial-Grade Specs**
    - *Current state:* PAR (RFC 9126), DPoP (RFC 9449), `private_key_jwt`, and PKCE `S256` are complete. Missing: **mTLS client auth and certificate-bound tokens (RFC 8705)**, **JAR (RFC 9101)**, **JARM**, **CIBA**, **RAR (RFC 9396)**, **RFC 9470 Step-Up Authentication Challenge**, and **pairwise subject identifiers** (`subject_types_supported` is `["public"]` only in [oauth.md](oauth.md)).
    - *Impact:* Required for Open Banking, healthcare, and European eID/wallet deployments.

12. **HSM / Cloud KMS / OpenBao Transit Remote Signing & FIPS 140-3 Option**
    - *Current state:* Signing keys are envelope-encrypted at rest in PostgreSQL (`enc:v1:` AES-256-GCM) and decrypted in memory via pure-RustCrypto. `TokenSigner` ([crypto.rs](../crates/domain/src/ports/crypto.rs)) is already an `async_trait`, and OpenBao Helm manifests exist ([openbao.yaml](../deploy/helm/rciam/templates/openbao.yaml)), but remote signing (AWS/GCP/Azure KMS, PKCS#11, OpenBao Transit) and a FIPS 140-3 crypto backend are not yet implemented.
    - *Impact:* Regulated buyers frequently mandate non-exportable HSM/KMS keys and FIPS 140-3 validated cryptography.

13. **Adaptive Risk & Fraud Engine**
    - *Current state:* Self-registration includes honeypot, timing, user-agent, CIDR/domain, and CAPTCHA checks ([tenant.rs](../crates/domain/src/models/tenant.rs)), and WebAuthn tracks counter anomalies, but login lacks built-in geo-velocity/impossible-travel, device fingerprinting, IP reputation, or risk scoring. *(Mitigation today: `CustomScript` and REST steps in `AuthFlowEngine` ([auth_flow.rs](../crates/domain/src/models/auth_flow.rs)) provide clean extension points for external risk engines.)*

14. **Developer Ecosystem (Official SDKs & Terraform Provider)**
    - *Current state:* OpenAPI 3.1, `rciam` CLI, `rciam-mcp`, YAML bootstrap, and `/admin/config/import` provide strong automation primitives, but there are no official framework SDKs (TypeScript/Next.js, iOS/Android, Go, Python, Java, .NET) or Terraform provider.
    - *Impact:* SDKs drive developer adoption; Terraform drives platform-engineering standardization.

---

## 5. Strategic Focus

Rather than chasing parity across every legacy feature in Keycloak or PingFederate, rCIAM has a sharp, defensible wedge: **the high-assurance, low-footprint, Rust-native OAuth 2.1 + Agentic Identity + Post-Quantum CIAM platform with PingFederate-grade token contracts and authentication flows.**

Recommended execution sequence:

1. **Phase 1 — Production & Security Hardening (P0):** OP-side OIDC Logout → Persistent per-user lockout + Valkey distributed rate limiting + HIBP screening → Prometheus `/metrics` + OpenTelemetry OTLP → Live staging validation & expanded OIDF certification.
2. **Phase 2 — CIAM & B2B SaaS Unlock (P1):** General event webhooks → B2B Organizations + email-domain HRD → First-class RBAC + persistent federated account linking → Social connector presets, magic links & pluggable notification/SMS port.
3. **Phase 3 — Enterprise Federation & Provisioning (P1):** SCIM 2.0 (inbound + outbound) → SAML 2.0 IdP mode (reusing pure-Rust XML-DSig and `TokenContract`).
4. **Phase 4 — Regulated Industry & Ecosystem (P2):** FAPI 2.0 completion (mTLS, JAR, JARM, pairwise `sub`) → Remote signing (`OpenBao Transit`, KMS, PKCS#11) + optional FIPS 140-3 crypto feature → OpenAPI-generated Terraform provider & thin reference SDKs.
