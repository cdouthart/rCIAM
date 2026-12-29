# Kubernetes Deployment Guide

rCIAM ships an official **Helm chart** at [`deploy/helm/rciam/`](../deploy/helm/rciam/) that supports three deployment topologies using `networking.k8s.io/v1` **Ingress** and **OpenBao** (via External Secrets Operator) for production secrets management:

1. **Local Kubernetes (`values-local.yaml`)** — Docker Desktop, Podman Desktop / `podman machine`, minikube, kind, and k3s. Zero external operators required.
2. **Tenant-Isolated (`values-tenant-isolated.yaml`)** — Dedicated Kubernetes namespace per customer (`rciam-<tenant>`) with **Option A** (external managed PostgreSQL & Valkey per tenant) as the default, Pod Security Standards `restricted`, `ResourceQuota`, `LimitRange`, default-deny `NetworkPolicy`, and per-tenant OpenBao secrets.
3. **SaaS Multi-Tenant (`values-saas-multitenant.yaml`)** — Shared HA control and data plane serving many logical rCIAM tenants (`/t/<slug>`), with CloudNativePG synchronous replication + failover quorum, optional Barman Cloud backups, HPA/PDB, stateless multi-replica `rciam-bff`, and OpenBao secrets.

> [!NOTE]
> The legacy raw Kustomize manifests in [`deploy/kubernetes/`](../deploy/kubernetes/) remain as a reference starting point. New deployments should use the Helm chart in [`deploy/helm/rciam/`](../deploy/helm/rciam/).

---

## Architecture & Runtime Characteristics

| Workload | Container Image | Port | Health Probes | Scaling Notes |
| :--- | :--- | :--- | :--- | :--- |
| `rciam-server` | `rciam-server` | `8080` | `/healthz` (liveness/startup), `/readyz` (PostgreSQL readiness) | Horizontally scalable (HPA). Holds 1 PostgreSQL `LISTEN` connection per replica — do **not** use transaction-pooling PgBouncer. Supports `--migrate-only` for pre-upgrade migration Jobs and `RCIAM_LOG_FORMAT=json`. |
| `rciam-bff` | `rciam-bff` | `3000` | `/healthz` (liveness), `/readyz` (Valkey ping when enabled) | Horizontally scalable and **fully stateless** when `BFF_VALKEY_URL` is configured (both sessions and single-use PKCE transactions are stored in Valkey). |
| `rciam-mcp` | `rciam-mcp` | `8090` | `/healthz` (liveness), `/readyz` (upstream `rciam-server` check) | Runs `replicas: 1` with `strategy: Recreate` because `rmcp`'s `LocalSessionManager` holds Streamable HTTP sessions in memory. |

All three container images run as non-root UID/GID `65532:65532` and comply with the Kubernetes Pod Security Standard **`restricted`** profile (`readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`).

### Valkey Topology Constraints

- **Audit Streams (`RCIAM_AUDIT__VALKEY__URL`)**: Does **not** support Valkey Cluster discovery. Use a standalone or Sentinel/managed non-cluster Valkey endpoint.
- **Registration Challenge Store (`ValkeyRegistrationChallengeStore`)**: Falls back to in-memory when `RCIAM_FEDERATION_STATE__VALKEY_CLUSTER=true`.
- **BFF Sessions & PKCE Store (`BFF_VALKEY_URL`)**: Supports both standalone (`BFF_VALKEY_CLUSTER=false`) and cluster (`BFF_VALKEY_CLUSTER=true`).
- **Federation State (`RCIAM_FEDERATION_STATE__BACKEND`)**: Defaults to `postgres` across all profiles. The optional Hyperspike Valkey Cluster (`valkey.stateCluster.enabled: true`) requires `rediss://`, `noeviction`, and a 2-phase rollout (see [Federation State Rollout](#2-phase-federation-state-rollout-saas-only)).

---

## 1. Local Kubernetes (`values-local.yaml`)

Designed for zero-operator local clusters (**Docker Desktop**, **Podman**, **minikube**, **kind**, **k3s**). It deploys:
- 1-replica PostgreSQL 16 `StatefulSet` (with PVC)
- 1-replica standalone Valkey 8 `StatefulSet` (AOF, with PVC)
- Mailpit (`1025` SMTP, `8025` Web UI)
- `rciam-server`, `rciam-bff` (Admin Console), and `rciam-mcp` (read-only)
- Dev-only Secrets and inline `admin-bootstrap.yaml`

### Build & Load Local Images

The Helm chart (`values-local.yaml`) is provider-agnostic. The `Makefile` image-loading and reload targets support `K8S_PROVIDER=none|kind|minikube|kiri|k3s|custom` (plus optional `K8S_CONTEXT=<ctx>`):

```bash
# Build all three images locally (add DOCKER=podman or DOCKER="docker --context kiri")
make docker-build

# Load images into your cluster if it does not share the host daemon:
# kiri:
make k8s-local-load DOCKER="docker --context kiri" K8S_PROVIDER=kiri
make k8s-local-up K8S_CONTEXT=kiri
make k8s-local-reload-server DOCKER="docker --context kiri" K8S_PROVIDER=kiri K8S_CONTEXT=kiri

# kind (Podman Desktop / Docker):
make k8s-local-load DOCKER=podman K8S_PROVIDER=kind KIND_CLUSTER=<your-cluster-name>
# (Existing kind-* aliases still work, e.g. DOCKER=podman make kind-up KIND_CLUSTER=<name>)

# minikube:
make k8s-local-load K8S_PROVIDER=minikube MINIKUBE_PROFILE=minikube

# k3s:
make k8s-local-load K8S_PROVIDER=k3s

# Any other provider:
make k8s-local-load K8S_PROVIDER=custom IMAGE_LOAD_CMD='<your-loader-cmd>'

# Docker Desktop Kubernetes (default K8S_PROVIDER=none):
# Images built with the matching daemon are already available locally.
```

### Deploy & Access

```bash
make k8s-local-up
# Equivalent to:
# helm upgrade --install rciam deploy/helm/rciam \
#   -f deploy/helm/rciam/values-local.yaml \
#   --namespace rciam --create-namespace
```

Port-forward the services:

```bash
kubectl -n rciam port-forward svc/rciam-server 8080:80
kubectl -n rciam port-forward svc/rciam-bff 3000:80
kubectl -n rciam port-forward svc/rciam-mcp 8090:80
kubectl -n rciam port-forward svc/rciam-mailpit 8025:8025
```

Verify endpoints:
- Server health & readiness: `http://localhost:8080/healthz`, `http://localhost:8080/readyz`
- OIDC discovery: `http://localhost:8080/t/admin/.well-known/openid-configuration`
- Management Console: `http://localhost:3000` (local bootstrap user: `admin@example.com` / `password123`)
- MCP server health: `http://localhost:8090/healthz`, `http://localhost:8090/readyz`
- Mailpit UI: `http://localhost:8025`

Tear down:

```bash
make k8s-local-down
```

---

## 2. Tenant-Isolated Deployments (`values-tenant-isolated.yaml`)

Each customer/tenant receives a dedicated Kubernetes namespace (e.g., `rciam-acme`) with:
- Pod Security Admission labels (`enforce: restricted`)
- Namespace `ResourceQuota` and `LimitRange`
- Default-deny `NetworkPolicy` with explicit allow rules for Ingress, DNS, managed DB/Valkey CIDRs, SMTP, and HTTPS
- Dedicated `ServiceAccount`s (`automountServiceAccountToken: false`)
- Dedicated **OpenBao** secret paths and encryption keys (`master-key`, `dpop-nonce-secret`, `registration-hmac-secret`, `audit-hmac-secret`)
- Dedicated **Ingress** TLS hostnames (`auth.<tenant>.example.com`, `admin.<tenant>.example.com`)
- Install-time `migrate` `initContainer` + `pre-upgrade` Helm migration Hook (`rciam-server --migrate-only`) so runtime pods can use non-DDL database credentials

### Data Plane Strategy: Option A (Recommended Default)

This profile defaults to **Option A — External Managed PostgreSQL & Valkey per tenant** (e.g., RDS/Aurora/Cloud SQL + ElastiCache/Memorystore):
- Strongest blast-radius isolation and complete noisy-neighbor protection
- Independent per-tenant backup, snapshot, and point-in-time recovery (PITR)
- Lowest operational burden (no per-namespace DB operator lifecycle)
- Credentials managed in OpenBao at `secret/data/rciam/tenants/<tenant>/server` and `.../bff`

*(Alternative: If you run in an on-prem or air-gapped environment without managed cloud databases, set `postgresql.cnpg.enabled: true` and supply an in-cluster non-cluster Valkey service URL in OpenBao.)*

### Deploy a Tenant Namespace

1. Create the namespace with Pod Security labels (or enable `namespace.create: true`):
   ```bash
   kubectl create namespace rciam-acme
   kubectl label namespace rciam-acme \
     pod-security.kubernetes.io/enforce=restricted \
     pod-security.kubernetes.io/audit=restricted \
     pod-security.kubernetes.io/warn=restricted
   ```
2. Label your Ingress controller namespace so `NetworkPolicy` allows inbound HTTP traffic:
   ```bash
   kubectl label namespace ingress-nginx rciam.io/allow-ingress=true
   ```
3. Seed tenant secrets and create the Kubernetes auth role in OpenBao (see [OpenBao Setup](#4-openbao-secrets-management)).
4. Install the Helm release:
   ```bash
   helm upgrade --install rciam-acme deploy/helm/rciam \
     -f deploy/helm/rciam/values-tenant-isolated.yaml \
     --namespace rciam-acme \
     --set server.config.baseUrl=https://auth.acme.example.com \
     --set bff.config.publicUrl=https://admin.acme.example.com \
     --set openbao.auth.role=rciam-acme \
     --set openbao.paths.server=rciam/tenants/acme/server \
     --set openbao.paths.bff=rciam/tenants/acme/bff \
     --set ingress.server.host=auth.acme.example.com \
     --set ingress.bff.host=admin.acme.example.com \
     --set 'ingress.tls[0].hosts={auth.acme.example.com,admin.acme.example.com}'
   ```

- **Single-tenant vs. control-plane tenant**: By default `values-tenant-isolated.yaml` sets `server.config.globalAdminTenant: "admin"` and `bff.config.globalTenant: "admin"`. For a single-customer instance serving only `acme`, override both to `acme` (or set `globalAdminTenant: ""` to disable control-plane pinning).
- **Automated onboarding**: For onboarding at scale, store one minimal values file per tenant in Git and deploy via Argo CD `ApplicationSet` (Git directory generator) or Flux `Kustomization` / `HelmRelease`.

---

## 3. SaaS Multi-Tenant Deployments (`values-saas-multitenant.yaml`)

Serves many logical rCIAM tenants (`https://auth.example.com/t/<slug>`) on a shared HA platform.

### Prerequisites
- **CloudNativePG** 1.31.0+
- **cert-manager** (for Ingress TLS and optional Valkey Cluster TLS)
- **External Secrets Operator (ESO)** configured with **OpenBao**
- **Non-cluster Valkey** (managed or Sentinel) for audit streams, BFF sessions, and BFF PKCE transactions
- *(Optional)* **Barman Cloud Plugin** 0.16.0+ for PostgreSQL WAL archiving and scheduled backups (`postgresql.cnpg.backup.enabled: true`)
- *(Optional)* **Hyperspike Valkey Operator** 0.5.4+ if enabling `valkey.stateCluster.enabled: true` (must include replica-attachment fix from `hyperspike/valkey-operator#414`)

### Key Production Controls
- **`rciam-server`**: `3–6` replicas (`autoscaling.enabled: true`), `PodDisruptionBudget` (`minAvailable: 2`), multi-zone and hostname `topologySpreadConstraints`, `terminationGracePeriodSeconds: 45` with `preStop` sleep `5s`, JSON structured logging.
- **Database connection budget**: `maxReplicas (6) × maxConnections (20) = 120` connections + `6` `LISTEN` connections + operator/maintenance reserve. Never place transaction-pooling PgBouncer in front of `rciam-server`.
- **`rciam-bff`**: `2` replicas, `PodDisruptionBudget` (`minAvailable: 1`), **stateless** with Valkey sessions & PKCE store (no sticky cookies required).
- **`rciam-mcp`**: `1` replica, `strategy: Recreate`, `allowWrites: false` by default.
- **Trusted proxies**: Set `server.config.trustedProxies` to your Ingress controller / load balancer CIDR so client IP rate limiting and audit logs record the real caller IP.
- **Least-privilege migrations**: `server.migrationJob.enabled: true` runs `rciam-server --migrate-only` as an `initContainer` on initial `helm install` (waiting cleanly for `ServiceAccount`, ESO-synced `Secret`, and in-cluster CNPG resources) and as a Helm `pre-upgrade` hook on upgrades using `migration-database-url`, while runtime pods set `server.config.database.runMigrations: false` and connect with `database-url`.
- **CNPG role & OpenBao credential wiring**: When `postgresql.cnpg.enabled: true`, provision separate `rciam_migrator` (DDL owner) and `rciam_app` (DML runtime) roles via CNPG `managed.roles` or post-bootstrap SQL, then store both connection strings in OpenBao (`secret/data/rciam/prod/server`) under `migration-database-url` and `database-url`.
- **Structured JSON logging**: `rciam-server`, `rciam-bff`, and `rciam-mcp` all emit JSON logs when `server.config.logFormat: "json"` (override individually with `bff.config.logFormat` / `mcp.config.logFormat`).

### 2-Phase Federation State Rollout (SaaS Only)

1. Deploy all replicas with `server.config.federationState.backend: "postgres"` and `valkey.stateCluster.enabled: true` (so pods can read versioned Valkey state while writing PostgreSQL).
2. Confirm CloudNativePG synchronous replication (`dataDurability: required`, `failoverQuorum: true`) and Valkey Cluster primary/replica roles + TLS.
3. Flip **all** replicas to `server.config.federationState.backend: "valkey"` in a single release.
4. For rollback, switch writers back to `"postgres"` while keeping the Valkey URL configured for at least the maximum federation state lifetime before removing it.

> [!CAUTION]
> **PITR Rollback Warning**: A PostgreSQL point-in-time restore can roll back revocations and replay-consume fences. Keep restored clusters isolated from live traffic and the original Valkey state store, and invalidate all outstanding federation state, grants, and affected sessions before cutover.

---

## 4. OpenBao Secrets Management

The Helm chart integrates with **OpenBao** via **External Secrets Operator (`external-secrets.io/v1`, configurable via `openbao.esoApiVersion`)** using OpenBao's Vault-compatible KV v2 API and Kubernetes authentication.

### Recommended KV v2 Secret Layout

**Server secret** (e.g., `secret/rciam/prod/server` or `secret/rciam/tenants/acme/server`):
```json
{
  "database-url": "postgres://rciam_app:<pw>@db:5432/rciam?sslmode=require",
  "migration-database-url": "postgres://rciam_migrator:<pw>@db:5432/rciam?sslmode=require",
  "audit-valkey-url": "rediss://:<pw>@valkey:6379",
  "audit-hmac-secret": "<random-32+-bytes>",
  "master-key": "<base64-or-64-hex-chars>",
  "dpop-nonce-secret": "<random-32+-bytes>",
  "registration-hmac-secret": "<random-32+-bytes>",
  "smtp-username": "<smtp-user>",
  "smtp-password": "<smtp-pass>"
}
```
*(Add `"state-valkey-url": "rediss://rciam-state:6379"` when `valkey.stateCluster.enabled: true`.)*

**BFF secret** (e.g., `secret/rciam/prod/bff` or `secret/rciam/tenants/acme/bff`):
```json
{
  "client-secret": "<random-32+-bytes>",
  "valkey-url": "rediss://:<pw>@valkey:6379"
}
```

### Example OpenBao Policy & Kubernetes Auth Role

```bash
bao policy write rciam-prod - <<EOF
path "secret/data/rciam/prod/*" {
  capabilities = ["read"]
}
EOF

bao write auth/kubernetes/role/rciam-saas-prod \
  bound_service_account_names=rciam-server \
  bound_service_account_namespaces=rciam-prod \
  policies=rciam-prod \
  ttl=1h
```

Verify sync in Kubernetes:

```bash
kubectl -n rciam-prod get secretstore,externalsecret
```

### Day-1 Tenant & Admin Bootstrap

Production profiles (`values-tenant-isolated.yaml` and `values-saas-multitenant.yaml`) keep `server.config.bootstrap.enabled: false`. On a brand-new database:

1. Prepare a temporary bootstrap manifest containing your initial tenant (`admin` or `<tenant>`), an `rciam-admin-bff` confidential client whose `secret` matches `bff/client-secret` in OpenBao, and an initial administrator user with `rciam:admin` / `rciam:admin:global` group membership.
2. Temporarily mount that Secret/ConfigMap via `server.extraVolumes` + `server.extraVolumeMounts` and run one `helm upgrade` with `server.config.bootstrap.enabled: true` (bootstrap is idempotent).
3. Verify login via the Admin Console (`bff.config.publicUrl`) or `rciam auth login`, then immediately set `server.config.bootstrap.enabled: false` and remove the temporary bootstrap Secret/ConfigMap.

### Secret Rotation Notes
- **`master-key`**: Add the previous key to `RCIAM_SECURITY__RETIRED_MASTER_KEYS` and increment `server.config.security.masterKeyId` before rotating so existing encrypted secrets remain readable during re-encryption.
- **Database/Valkey passwords**: Update in OpenBao, trigger ESO refresh (or wait for `openbao.refreshInterval`), and roll pods cleanly.
