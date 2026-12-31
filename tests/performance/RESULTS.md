# Isolated comparison

This is a smoke comparison, **not evidence of production capacity or a
throughput improvement**. A single sample was taken per scenario on a shared
host, using separate unoptimized Rust builds of the pre-change commit and the
changed tree, one application process at a time, the same test dataset and one
disposable PostgreSQL 16.16 instance. The host reported 16 logical CPUs. Audit
used the in-memory transport, federation state remained in PostgreSQL, and
discovery and JWKS caches were warmed before measurement. Node.js 26.12 drove
requests over loopback. `pg_stat_statements` tracked database calls. Both
servers used the default 30-connection pool. These results do not cover Valkey,
multiple application replicas, failover, or production-sized data.

| Scenario | Requests / concurrency | Requests/s before / after | p95 ms before / after | Relevant SQL calls per request before / after |
|---|---:|---:|---:|---:|
| Discovery, warm | 2000 / 20 | 2647 / 1803 | 11.96 / 18.59 | 2 / 0 |
| JWKS, warm | 2000 / 20 | 1946 / 1935 | 16.87 / 16.65 | 0 / 0 |
| Session-backed introspection, access-token hint | 20 / 4 | 5.37 / 4.45 | 1001.94 / 948.15 | 3 / 2 |
| Session-backed introspection, no hint | 20 / 4 | 6.92 / 4.52 | 876.74 / 916.73 | 4 / 3 |
| Pending device polling | 20 / 4 | 102.26 / 88.20 | 43.95 / 58.53 | 3 / 3 |

All responses passed the driver's checks. The device scenario's HTTP 400
responses were `authorization_pending`, as expected. Session-backed tests used
the same token; the device runs used the same pending codes at permitted
intervals. Relevant SQL counts exclude occasional independent maintenance and
cache-expiry queries. The discovery and active-session query reductions were
observed directly; the workload does not show a reliable latency or throughput
gain, and the changed discovery sample was slower despite fewer database calls.

Before making a deployment decision, repeat with multiple randomized runs,
production-like data and hardware, cold and warm caches, representative
concurrency, real federation fixtures, and independently agreed acceptance
targets. Capture database pool waits, contention, query plans, WAL, Valkey
health and audit loss alongside application latency.

## Replay-fence promotion smoke test

Separately, a disposable PostgreSQL 16 primary and a real streaming standby
were configured for synchronous acknowledgment, with standalone Valkey for
state. The test consumed a federation state, reinserted its payload to simulate
stale Valkey data, abruptly stopped the primary, and promoted the standby. The
acknowledged fence was present after promotion and the restored payload was not
accepted. The promoted standalone test server had no new synchronous standby,
so the adapter also rejected consumption rather than accepting an unfenced
commit. This checks one promotion path only; it is not a CloudNativePG quorum,
partition, split-brain or backup/restore test.

## Valkey replica promotion smoke test

Separately, a disposable six-node Valkey 8.1.13 Cluster had three primaries
and one replica per primary. Against synchronously acknowledged PostgreSQL,
the adapter consumed a state and restored its payload; the payload was
confirmed present on the corresponding Valkey replica before abruptly
stopping its primary. After that replica was promoted and cluster slots
recovered, the existing client read the restored payload and the PostgreSQL
fence rejected its reuse. This is one controlled failover scenario, not an
operator, network-partition, concurrent failover, or data-loss test.

## Phase 1 Item 4 — Conformance & Live Staging Gate

Verified on `2026-12-31` against fresh-start schema (`0001`–`0014`), release
Docker Compose stack, live PostgreSQL 16, standalone Valkey 8, a 6-node Valkey
8 Cluster (3 primaries + 3 replicas), Mailpit, Chromium/Chrome Playwright
WebAuthn, and the full 6-plan OIDF Conformance Suite (`release-v5.1.30`,
`f83df4e2`).

### Live Infrastructure & Functional E2E
- Fresh-start Compose PostgreSQL 16 `_sqlx_migrations`: **`14` applied, all
  succeeded (`bool_and(success) = t`)**.
- Disposable live `#[ignore]` integration tests (Postgres 16, standalone
  Valkey 8, 6-node Valkey 8 Cluster with `cluster_state:ok`): **8/8 passed**
  (`client_assignments_postgres`, `session_postgres` x3,
  `valkey_rate_limit_store_cluster_sliding_window_roundtrip`,
  `valkey_streams_publish_consume_and_ack_roundtrip`,
  `valkey_streams_shared_connection_polling_roundtrip`,
  `discovery_invalidation_reaches_replicas_and_recovers_after_disconnect`).
- Functional E2E suites `01`–`06`, `08-oidc-single-logout`,
  `09-lockout-ratelimit-hibp` (5/5 including live HIBP k-anonymity screening),
  and `10-observability-metrics` all passed.
- Playwright WebAuthn passkey/security-key suite
  `tests/functional/suites/11-webauthn-passkey.test.mjs`: **3/3 passed on
  Chromium** (1.77s) and **3/3 passed on Google Chrome** (1.68s). Firefox does
  not expose CDP `WebAuthn.addVirtualAuthenticator` in `playwright-core`;
  macOS Safari, iOS, and Android remain manual physical-device checks per
  `docs/authenticator-runbook.md`.

### Live Load Tests (`tests/performance/load.mjs`) & `/metrics`
Measured against the release-binary Docker Compose stack (single host, smoke
verification — not a production capacity benchmark):

| Scenario | Requests / concurrency | Requests/s | p50 ms | p95 ms | p99 ms | Failed |
|---|---:|---:|---:|---:|---:|---:|
| `discovery` | 1000 / 20 | 2767.9 | 5.22 | 16.45 | 28.65 | 0 |
| `jwks` | 1000 / 20 | 3081.2 | 4.79 | 9.56 | 29.28 | 0 |
| `email-otp-send` (temp tenant, Mailpit) | 25 / 5 | 133.3 | 25.11 | 46.90 | 81.73 | 0 |
| `email-otp-verify` (Mailpit codes) | 25 / 5 | 95.3 | 33.54 | 72.57 | 109.81 | 0 |

Prometheus `/metrics` scrape confirmed expected counters and clean
`MatchedPath` route templates (zero raw UUID/slug label leaks):
`rciam_authenticator_otp_verify_total{purpose="login_otp",outcome="verified"} 25`,
`rciam_account_lockouts_total{outcome="locked"} 3`,
`blocked_while_locked 4`, `rciam_rate_limit_decisions_total{outcome="allowed"} 257`,
and `limited 3`.

### OIDF Conformance Suite (`tests/conformance/run.sh --verbose --no-parallel`)
Log: `20261231-071853` — **`runner_exit_code: 0`**, **`script_exit_code: 0`**.
Zero unexpected failures, zero unexpected warnings, zero unexpected skips.

| Plan | Modules | Successes | Failures | Warnings | Time |
|---|---:|---:|---:|---:|---:|
| `oidcc-config` | 1 | 29 | 0 | 0 | 1.2s |
| `oidcc-basic` | 35 | 1,697 | 0 | 1 (expected) | 83.8s |
| `oidcc-rp-initiated-logout` | 11 | 500 | 0 | 0 | 21.4s |
| `oidcc-backchannel-rp-initiated-logout` | 2 | 85 | 0 | 0 | 3.1s |
| `oidcc-frontchannel-rp-initiated-logout` | 2 | 81 | 0 | 0 | 3.1s |
| `oidcc-dynamic` | 23 | 618 | 17 (all expected) | 0 | 72.0s |

### Security Audit & Threat Model
- Inactive-backend `cargo tree` guard: clean (`rsa v0.9.` and `libsqlite3-sys v` absent).
- `cargo-audit v0.23.0` (`--deny warnings`, 487 deps scanned): **passed** (exit 0; 3 documented ignores matching `.github/workflows/security.yml`).
- `cargo-deny v0.22.3` (`cargo deny check`): **passed** (`advisories ok, bans ok, licenses ok, sources ok`).
- Formal threat model & external pentest scope authored in `docs/threat-model.md`.
