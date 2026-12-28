# Legacy Kustomize Kubernetes Reference

> [!NOTE]
> The primary, supported Kubernetes deployment model is now the **Helm chart** at [`deploy/helm/rciam/`](../helm/rciam/), documented in [`docs/kubernetes.md`](../../docs/kubernetes.md).
>
> It supports:
> - **Local Kubernetes** (`values-local.yaml`) — Docker Desktop, Podman, minikube, kind, k3s
> - **Tenant-Isolated** (`values-tenant-isolated.yaml`) — dedicated namespace per customer with Option A (external managed DB/Valkey) and OpenBao secrets
> - **SaaS Multi-Tenant** (`values-saas-multitenant.yaml`) — HA CloudNativePG sync+quorum, Barman Cloud backups, HPA/PDB, stateless BFF, Ingress TLS, and OpenBao secrets

The Kustomize manifests in this directory (`namespace.yaml`, `postgres.yaml`, `valkey-state.yaml`, `server.yaml`, `kustomization.yaml`, and `examples/server-network-policy.yaml`) are retained as a raw-manifest reference for `rciam-server`, CloudNativePG, and Hyperspike Valkey Operator. Render them with:

```bash
kubectl kustomize deploy/kubernetes
```

For full architecture, OpenBao setup, migration Job hooks, 2-phase federation state rollout, and PITR rollback warnings, see [`docs/kubernetes.md`](../../docs/kubernetes.md).
