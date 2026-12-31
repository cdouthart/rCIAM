# Authenticator Operations Runbook

Operational reference for rCIAM's unified authenticator platform (TOTP, Email OTP, and Passkeys / WebAuthn Level 3), including observability metrics, incident response playbooks, staged tenant rollout, and the manual cross-platform WebAuthn verification matrix.

## 1. Observability Metrics & Alerting

rCIAM emits structured tracing events under target `rciam::metrics` for authenticator operations. Events intentionally **exclude** OTP codes, WebAuthn challenges, assertions, TOTP seeds, tokens, secrets, and raw email addresses.

| Metric (`metric=`) | Fields | Outcomes | Recommended Alert Threshold |
| :--- | :--- | :--- | :--- |
| `authenticator.otp.send` | `tenant_id`, `purpose`, `outcome` | `sent`, `rate_limited`, `disabled` | `rate_limited` > 20/min per tenant, or `sent` > 3× 7-day baseline |
| `authenticator.otp.verify` | `tenant_id`, `purpose`, `outcome` | `verified`, `invalid_code`, `expired`, `locked_out` | `invalid_code` / `verified` ratio > 0.5 over 10 min, or any spike in `locked_out` |
| `authenticator.mail.delivery` | `job_type`, `outcome` | `sent`, `failed` | `failed` > 5% over 5 min or > 10 consecutive failures |
| `authenticator.webauthn.verify` | `tenant_id`, `outcome` | `verified`, `counter_anomaly`, `failed` | **Any** `counter_anomaly` (P2 security investigation); `failed` > 30% over 10 min |
| `authenticator.admin.action` | `tenant_id`, `action`, `count` | `rename`, `suspend`, `reactivate`, `revoke`, `revoke_all`, `require_reenrollment`, `change_email`, `enrollment_invitation`, `bulk_execute` | `revoke_all` or `bulk_execute` > 10 users in 10 min (review audit trail) |

### Log / Dashboard Queries
Filter structured JSON logs by `"target": "rciam::metrics"` and aggregate by `metric`, `tenant_id`, and `outcome`. In addition, `rciam-server` automatically bridges these events into native low-cardinality Prometheus counters (dropping `tenant_id`) on the internal `/metrics` listener — see [observability.md](observability.md) for the full catalog (`rciam_authenticator_otp_send_total`, `rciam_authenticator_otp_verify_total`, `rciam_authenticator_mail_delivery_total`, `rciam_authenticator_webauthn_verify_total`, `rciam_authenticator_admin_actions_total`). Pair these with the PostgreSQL pool gauges (`rciam_db_pool_connections_*`) and Valkey health alerts described in [tests/performance/README.md](../tests/performance/README.md).

---

## 2. Incident Response Playbooks

### 2.1 Email Bombing, OTP Send Spike, or Brute Force
1. Check `authenticator.otp.send` (`outcome=rate_limited`) and `authenticator.otp.verify` (`outcome=invalid_code` / `locked_out`) to confirm whether abuse is localized to one tenant, IP, or account.
2. Query tamper-evident audit events via `GET /t/{tenant_slug}/admin/audit/events` filtered by `RateLimit.Exceeded` and `Mfa.ChallengeFailure`.
3. Confirm Valkey rate-limit keys (`otp_send_ip`, `otp_send_tenant`, `otp_send_cooldown`, `otp_send_hourly`, `otp_verify_ip`) are healthy and not failing open.
4. If the tenant does not strictly require Email OTP sign-in, disable `authenticators.email_otp.enabled` immediately (address verification for registration and email change remains available).
5. Note: resending an OTP does **not** reset `users.consecutive_otp_failures`; locked accounts remain protected against distributed guessing.

### 2.2 WebAuthn Signature Counter Regression (`counter_anomaly`)
Synced passkeys typically report `sign_count = 0` on every use and do **not** trigger anomalies. A regression (`previous_count > 0` and `reported_count < previous_count`, or `reported_count == previous_count` on a previously incrementing roaming key) indicates a potential cloned authenticator.
1. Inspect `Authenticator.CounterAnomaly` in `/t/{tenant_slug}/admin/audit/events`.
2. Verify with the user whether they recently restored/replaced the hardware key or experienced a firmware reset.
3. If unconfirmed, revoke the authenticator via `POST /t/{tenant_slug}/admin/users/{user_id}/authenticators/{id}/revoke` with `revoke_sessions: true` and a documented reason (requires phishing-resistant admin step-up).
4. Issue a single-use enrollment invitation if the user needs to register a replacement key.

### 2.3 FIDO MDS3 Metadata Refresh / Local BLOB Rotation
- **Local/mounted BLOB:** Replace the mounted MDS3 BLOB file atomically, verify its JWT signature against the pinned FIDO root CA, and roll server pods (or wait for reload interval).
- **Fail-closed posture:** Tenants enforcing direct attestation with an AAGUID allowlist will reject registrations if the MDS3 metadata cannot be verified or reports a compromised authenticator status (`REVOKED` / `USER_KEY_PHYSICAL_COMPROMISE` / `USER_KEY_REMOTE_COMPROMISE`).

### 2.4 Relying Party (RP) ID & Custom Domain Changes
- Each tenant has an immutable `rp_id` once passkeys are enrolled. **Changing `rp_id` strands all existing passkeys for that tenant.**
- Before onboarding a custom domain:
  1. Decide whether it will share an existing `rp_id` via Related Origin Requests (`GET /.well-known/webauthn`) or operate as a separate tenant/RP ID.
  2. Register only exact, lowercase HTTPS origins in the tenant's `allowed_origins`.
  3. Update Apple Associated Domains (`/.well-known/apple-app-site-association`) and Android Asset Links (`/.well-known/assetlinks.json`) for native apps.

### 2.5 Tamper-Evident Audit Chain Verification & Export
- Verify per-tenant SHA-256 hash chain integrity:
  ```sh
  GET /t/{tenant_slug}/admin/audit/verify-chain
  ```
- Export audit events for SIEM ingestion or incident archival:
  ```sh
  GET /t/{tenant_slug}/admin/audit/events/export
  ```
- Treat any chain break as a **P1 integrity incident**: snapshot the `audit_events` table, preserve database WAL logs, and restrict superuser DB access.

### 2.6 Migration `0012` Rollback Procedure
`migrations/0012_unified_authenticators_and_audit.sql` is backward compatible and leaves existing `user_totp` data intact. If rollback is required:
1. Disable `email_otp.enabled` and `webauthn.enabled` for all tenants so no new traffic depends on the new tables.
2. Verify no user has multiple `user_totp` rows (restoring `UNIQUE (tenant_id, user_id)` fails if duplicates exist).
3. Back up `audit_events` if retention is required.
4. Execute `migrations/rollback/0012_unified_authenticators_and_audit.down.sql`.
5. Redeploy the previous server binary version.

---

## 3. Staged Tenant Rollout Plan

Default per-tenant feature flags keep existing TOTP behavior unchanged:

| Flag | Default | Notes |
| :--- | :--- | :--- |
| `totp.enabled` | `true` | Existing TOTP users continue signing in unchanged |
| `email_otp.enabled` | `false` | Opt-in only; AAL1, never phishing-resistant |
| `webauthn.enabled` | `false` | Opt-in per tenant after RP ID & origins are locked |
| `require_mfa_on_self_registration` | `true` | Email OTP alone does not satisfy enrollment |

### Stages & Exit Gates

| Stage | Scope | Actions | Exit Gate / Soak |
| :--- | :--- | :--- | :--- |
| **Stage 1: Internal Canary** | 1 internal tenant | Enable `webauthn.enabled = true`; run virtual-authenticator E2E + manual cross-platform matrix below; verify mail delivery and audit chain | 7 days, 0 P1/P2 bugs, `audit/verify-chain` green |
| **Stage 2: Pilot Tenants** | 3–5 opt-in customer tenants | Confirm `rp_id` and `allowed_origins`; enable `webauthn.enabled` (and `email_otp.enabled` only where explicitly requested); monitor `rciam::metrics` | 14 days, mail failure < 1%, WebAuthn verify error rate < 2%, 0 unresolved `counter_anomaly` |
| **Stage 3: General Availability** | Eligible tenants (still opt-in per flag) | Publish self-service docs and support playbooks; keep defaults safe (`email_otp.enabled = false`, `webauthn.enabled = false`) | Ongoing SLO review |

**Instant rollback trigger:** Setting `webauthn.enabled = false` or `email_otp.enabled = false` immediately disables the corresponding endpoints for that tenant without requiring a deploy or database migration.

---

## 4. Manual Cross-Platform WebAuthn Test Matrix

Automated tests cover server-side policy, negative cases, and DTO redaction. Before Stage 2 rollout, complete this manual matrix against the staging/canary tenant:

| Platform / Browser | Synced Passkey | Device-Bound Passkey | Roaming Key (FIDO2) | Conditional UI Autofill | Cross-Device QR | Signal API Revocation |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| macOS / Chrome | ☐ | ☐ | ☐ | ☐ | ☐ | ☐ |
| macOS / Safari (Touch ID) | ☐ | ☐ | ☐ | ☐ | ☐ | N/A |
| macOS / Firefox | ☐ | ☐ | ☐ | ☐ | ☐ | N/A |
| Windows / Edge (Hello) | ☐ | ☐ | ☐ | ☐ | ☐ | ☐ |
| Windows / Chrome (Hello) | ☐ | ☐ | ☐ | ☐ | ☐ | ☐ |
| iOS / Safari (iCloud Keychain) | ☐ | ☐ | ☐ (NFC/Lightning/USB-C) | ☐ | ☐ | N/A |
| Android / Chrome (Google Password Mgr) | ☐ | ☐ | ☐ (NFC/USB-C) | ☐ | ☐ | ☐ |

Also verify negative UX flows manually: user cancellation, timeout, duplicate credential registration, revoked passkey immediate rejection, and fallback to TOTP when WebAuthn is unavailable.

---

## 5. Support Troubleshooting Quick Reference

- **"Invalid or expired verification code":** Confirm the code was entered within the configured lifetime (default 5 min, max 10 min), is the most recently requested code (new sends invalidate prior codes), and the user has not hit the 5-attempt per-code or cumulative consecutive failure limit.
- **Admin receives `403` on authenticator mutation:** Verify the admin holds the required granular permission (`authenticators:write`, `authenticators:revoke`, `authenticators:recover`, or `authenticators:manage_privileged`), is targeting a lower-privilege user (never self-weakening), and has completed recent **phishing-resistant** step-up (`amr` contains `fido` or `hwk` with `uv`/`mfa`).
- **User stuck in recovery state:** Revoking a user's last active authenticator places the account into `recovery_required_at` rather than downgrading to password-only or email-only access. Issue a single-use enrollment invitation or follow tenant-approved recovery verification.
