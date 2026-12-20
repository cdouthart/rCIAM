# Kubernetes deployment reference

These manifests are a starting point, not a verified production deployment.
Install CloudNativePG 1.31.0, Hyperspike Valkey Operator 0.5.4 and cert-manager
separately. Verify their release artifacts, supported Kubernetes versions,
licenses, storage classes, topology and security policies before use. The
`rciam-valkey-issuer` Issuer must exist in the `rciam` namespace. The server
image must trust the issuer CA, including certificates for every Valkey Cluster
node returned by cluster discovery.

Valkey Operator 0.5.4 includes the replica-attachment fix from
[hyperspike/valkey-operator#414](https://github.com/hyperspike/valkey-operator/pull/414);
older versions affected by
[hyperspike/valkey-operator#186](https://github.com/hyperspike/valkey-operator/issues/186)
may create additional primaries instead of replicas. Do not infer HA from
`spec.replicas`: verify the actual cluster roles and promotion behavior.

Replace `rciam-server:local` with a pinned image. Provision the `rciam-runtime`
Secret outside this repository with `database-url`, `state-valkey-url`,
`audit-valkey-url`, and `audit-hmac-secret` keys. Use TLS and least-privilege
credentials. The state URL must use `rediss://` and point to the operator's
`rciam-state` service. Keep the audit transport on a separately provisioned,
failover-capable Valkey service: the current audit transport does not support
Valkey Cluster discovery. Configure network policies, ingress TLS, backup
storage and alerts for the target environment.

`examples/server-network-policy.yaml` is an **opt-in template**, not included in
the kustomization. Before applying it, label the authorized ingress namespace
`rciam.io/allow-server-ingress=true` and adapt the selectors and egress rules
for DNS (including NodeLocal DNS), the separate audit service, SMTP, upstream
identity providers, REST hooks and any nonstandard ports. Its HTTPS rule allows
outbound TCP 443 broadly; narrow it with deployment-specific controls where
possible. It protects only server pods, not the database, Valkey or operator
pods. Add their required policies separately, accounting for replication,
operator control, monitoring and backup traffic. Verify CNI enforcement, Service
DNAT behavior, health probes and all flows in a staging cluster before rollout.

Render with `kubectl kustomize deploy/kubernetes`. The application starts with
PostgreSQL federation state; the state Valkey URL is configured only for
reading versioned state. Provision and verify the Valkey cluster and synchronous
PostgreSQL replication before enabling new Valkey state.

## Consistency and rollout

The PostgreSQL cluster requires synchronous replication and failover quorum.
Both are necessary: synchronous acknowledgments alone do not ensure that an
eligible failover target contains every acknowledged commit. If the required
quorum is unavailable, writes must remain unavailable rather than downgrade
durability. Verify this behavior, storage fencing and recovery with the actual
operator and infrastructure before enabling the state backend.

Roll out the new binary and state-store URL to **all** replicas while
`RCIAM_FEDERATION_STATE__BACKEND=postgres`. Only then switch every replica to
`valkey`; versioned state is routed to Valkey while older state remains in
PostgreSQL. For rollback, first switch writers to `postgres` while keeping the
new binary and Valkey URL on all replicas. Wait at least the maximum federation
state lifetime, then remove the Valkey reader or deploy an older binary.
Changing the backend during a mixed-version rollout can break in-flight logins.

Valkey state is ephemeral and may be lost during failover. Each successful
consume also commits a PostgreSQL replay fence. Lost state and ambiguous results
fail closed; users must restart login. Do not configure eviction for the state
cluster. Fences are retained until one hour after the payload expiration;
synchronize and monitor application, PostgreSQL and Valkey clocks so their
maximum relative error remains safely below this margin. If that assumption
cannot be maintained, keep federation traffic disabled until state has been
invalidated. Alert on capacity, evictions, fence errors, replication/quorum loss,
database pool waits and dropped audit events.

After committing a fence, the server verifies that the configured number of
synchronous standbys have flushed WAL through the local commit. The database
role therefore needs visibility into `pg_stat_replication`, for example through
membership in `pg_read_all_stats`; grant this monitoring access explicitly after
assessing its disclosure implications. Missing visibility, standby
configuration changes, or an unconfirmed WAL position cause consumption to fail
closed. This confirmation does not replace failover quorum or storage fencing.
The manually provisioned ignored tests in the federation state adapter cover
synchronous standby operation, cancellation and promotion; they require
`RCIAM_TEST_DATABASE_URL` and `RCIAM_TEST_VALKEY_URL` and are excluded from the
basic CI live-service run because their required topologies differ.

The HPA permits six server replicas with 20 database connections each; reserve
at least 120 connections plus maintenance, operator and administrative capacity,
or reduce these limits. Each server also holds a PostgreSQL LISTEN connection.
Do not use transaction-pooling proxies for LISTEN connections.

`/healthz` is process liveness; `/readyz` checks PostgreSQL, not the optional
Valkey state store or every upstream service. Valkey loss causes affected
federation operations to fail closed without necessarily removing the replica
from service. Monitor these dependencies independently.

Configure PostgreSQL backups and WAL archiving for your storage provider and
exercise restore/PITR, operator failover, partitions, concurrent replay,
certificate rotation and rolling rollback before production. No live
Kubernetes, backup/restore or failover verification is implied by rendering
these manifests.

## Backup and recovery reference

The opt-in `../overlays/kubernetes-backup` adds the CloudNativePG Barman Cloud
plugin as WAL archiver and schedules a daily physical backup. Install and pin the
[Barman Cloud plugin 0.16.0](https://cloudnative-pg.io/plugin-barman-cloud/docs/installation/)
separately. Verify its release artifacts and prerequisites. Replace the
deliberately invalid destination URI, supply the `rciam-backup-credentials`
Secret externally, and configure provider-specific
TLS, encryption, retention, access controls and storage before rendering or
applying the overlay. Schedule, retention, RPO and RTO must be chosen for the
deployment. Monitor both base-backup success and WAL archive freshness; one
without the other does not provide PITR. Database/user Secrets and application
signing keys also need independently protected, tested backups.

CloudNativePG recovery creates a **new** cluster. Follow the
[plugin recovery procedure](https://cloudnative-pg.io/plugin-barman-cloud/docs/usage/#restoring-a-cluster)
and, for a point-in-time target, the
[CloudNativePG PITR instructions](https://cloudnative-pg.io/docs/1.31/recovery/#point-in-time-recovery-pitr).
Use a separate recovery destination and network isolation, verify the restored
database, and time the full recovery before planning a traffic switch.

**A point-in-time restore can roll back revocations and consume fences.**
Synchronous replication does not protect against this administrative rollback.
Keep restored services isolated from traffic and the original state store until
security state is reconciled. A recovery procedure must invalidate all
outstanding federation state in both PostgreSQL and the separate Valkey store,
and must address other rolled-back one-time grants, sessions, refresh tokens,
credential changes and key revocations before accepting traffic. If revocation
history cannot be reconstructed, revoke or rotate the affected credentials and
sessions according to the deployment's incident policy. Never reconnect an old
Valkey snapshot to a restored database and assume replay fencing remains valid.
No safe production cutover is implied without testing these steps.
