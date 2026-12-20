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
