<div align="center">
  <img src="docs/images/sentinel-logo.svg" width="140" alt="K8s Pro Sentinel logo">
  <h1>K8s Pro Sentinel</h1>
  <p><strong>Secret security for Kubernetes: least-privilege access, verified encryption at rest,
  and an answer to "who can actually read this Secret?"</strong></p>
  <p><a href="https://github.com/doodling-rsa/k8s-pro-sentinel/actions/workflows/ci.yml"><img src="https://github.com/doodling-rsa/k8s-pro-sentinel/actions/workflows/ci.yml/badge.svg" alt="CI"></a></p>
</div>

## Contents

- [What it does](#what-it-does)
- [Architecture](#architecture)
- [Quick start](#quick-start)
- [The Sentinel resource](#the-sentinel-resource)
- [How a reconcile works](#how-a-reconcile-works)
- [Who can read this Secret?](#who-can-read-this-secret)
- [kubectl plugin](#kubectl-plugin)
- [Development](#development)
- [Web UI (archived)](#web-ui-archived)
- [Research](#research)
- [License](#license)

## What it does

Kubernetes Secrets are only base64-encoded, stored in etcd unencrypted unless the cluster is
set up otherwise, and readable by far more identities than most teams realise. K8s Pro
Sentinel is an operator that puts a `Sentinel` next to each Secret you care about and keeps
watching it:

- **Least-privilege access.** Grants one subject `get` on *only that Secret* (a Role with
  `resourceNames`), repairs drift and cleans up after itself.
- **Encryption at rest, verified.** Checks that the API server encrypts Secrets in etcd (with
  a KMS provider when you ask for one) instead of assuming it.
- **Secret audit.** Flags values leaked into `last-applied-configuration`, Secrets exposed as
  environment variables, and Secrets that have not been rotated.
- **Who can read it.** Finds every subject that can read the Secret, directly or through
  indirect paths such as creating a pod that mounts it, and flags anyone unexpected.
- **`kubectl sentinel who-can-read`.** The same analysis on any cluster, or offline on
  rendered manifests, so it can gate a Helm chart in CI.

## Architecture

![Architecture](docs/diagrams/architecture.drawio.svg)

The operator never stores secret values: a `Sentinel` references an existing Secret, and
values placed in a custom resource (`spec.data`) are rejected, because custom resources are
not covered by encryption at rest. Everything it finds is written to the Sentinel's status,
so `kubectl`, GitOps tools and OLM consoles can show it without another UI.

## Quick start

Deploy the operator (needs a cluster and `kubectl`; build your own image or use a published one):

```sh
git clone https://github.com/doodling-rsa/k8s-pro-sentinel.git && cd k8s-pro-sentinel
make docker-build docker-push IMG=<registry>/sentinel-operator:tag
make deploy IMG=<registry>/sentinel-operator:tag
```

Govern a Secret:

```sh
kubectl create serviceaccount app-reader
kubectl create secret generic db-credentials --from-literal=password=change-me
kubectl apply -f config/samples/secops_v1alpha1_sentinel_rbac.yaml
kubectl get sentinels
```

```
NAME             SECRET           TYPE                READY   ENCRYPTION   UNEXPECTED READERS   AGE
db-credentials   db-credentials   RbacSecuredSecret   False   Unknown      1                    12s
```

`kubectl get sentinel db-credentials -o yaml` shows the conditions, findings and who can read
the Secret. Remove everything with `make undeploy`.

## The Sentinel resource

```yaml
apiVersion: secops.kavinduxo.com/v1alpha1
kind: Sentinel
metadata:
  name: db-credentials
spec:
  secretName: db-credentials       # an existing Secret in this namespace
  secretType: RbacSecuredSecret
  subjectKind: ServiceAccount      # or User
  serviceAccount: app-reader       # the one subject granted get on this Secret
  allowedReaders:                  # other subjects that may read it, not flagged
  - kind: ServiceAccount
    name: backup
    namespace: tools
```

| `secretType` | What the operator does |
|---|---|
| `BaseSecret` | Audits the Secret and who can read it |
| `RbacBaseSecret` | + grants one subject `get` on **only this Secret** |
| `SecuredSecret` / `RbacSecuredSecret` | + requires encryption at rest |
| `KMSSecuredSecret` / `RbacKMSSecuredSecret` | + requires a KMS encryption provider |

For Rbac types, `role` and `roleBinding` default to `<sentinel-name>-secret-reader`. The
operator refuses to take over a Role or RoleBinding it did not create.

Encryption at rest is a kube-apiserver setting that cannot be switched on from inside the
cluster, so the operator **verifies** it and reports `Enabled`, `Disabled` or `Unknown`. See
[docs/encryption/README.md](docs/encryption/README.md) for setting it up and for managed
clusters where the API server is not visible.

**Status.** Conditions `Ready`, `SecretFound`, `RBACReady` and `EncryptionAtRest`; an
`access` summary; and these findings:

| Finding | Severity |
|---|---|
| `PlaintextInLastAppliedAnnotation`: created with client-side `kubectl apply`, values copied into an annotation | High |
| `EncryptionAtRestDisabled` | High |
| `ExcessReaders`: subjects beyond the expected ones can read the Secret | High if direct or a broad group, else Medium |
| `ExposedAsEnvVar`: a pod reads the Secret through environment variables | Medium |
| `NotRotated`: unmodified for over 90 days | Low |
| `EncryptionAtRestUnknown` | Info |

## How a reconcile works

<img src="docs/diagrams/reconcile-workflow.drawio.svg" alt="Reconcile workflow" width="560">

A reconcile runs when the Sentinel or its Secret changes, when any Role, RoleBinding,
ClusterRole or ClusterRoleBinding changes, and every 10 minutes. Deleting a Sentinel removes
the Role and RoleBinding it created through owner references; the Secret itself is never
deleted.

## Who can read this Secret?

![Access analysis](docs/diagrams/access-analysis.drawio.svg)

Read access to a Secret is not only `get secrets`. Anyone who can create a pod in the
namespace can mount it; anyone who can exec into a pod that uses it can print it; anyone who
can impersonate, or mint a token for, a ServiceAccount that reads it, has it too. Sentinel
follows these paths, including chains of them, and explains each one:

```
CLASS       SUBJECT                            ACCESS    HOW
Unexpected  ServiceAccount shop/shop-migrator  indirect  create jobs.batch (pod template can mount the Secret)
                                                         via ClusterRoleBinding shop-migrations -> ClusterRole shop-migrations
Allowed     ServiceAccount shop/shop-api       direct    get, list, watch on the Secret via RoleBinding shop/shop-api -> Role shop/shop-api
```

Readers are classed as **Intended** (the Sentinel's subject), **Allowed**
(`spec.allowedReaders`), **Platform** (Kubernetes components and the operator),
**ClusterAdmin**, or **Unexpected**. Unexpected readers raise `ExcessReaders` and are listed
in `status.access`. Grants to broad groups such as `system:authenticated` are always flagged.

The paths, classes and limitations (RBAC only; admission policies and webhook authorizers are
not modelled) are described in [docs/access-analysis.md](docs/access-analysis.md).

## kubectl plugin

```sh
make build-plugin                  # builds bin/kubectl-sentinel; put it on your PATH
kubectl sentinel who-can-read db-credentials -n prod
kubectl sentinel who-can-read db-credentials -n prod -o wide --all   # include platform readers
kubectl sentinel who-can-read db-credentials -n prod -o json
```

The plugin does not need the operator. If a Sentinel governs the Secret, its expected readers
are used; otherwise pass them with `--allow sa:ns/name`, `user:name` or `group:name`.

Offline, it reads manifests, so a chart can be checked before it is installed:

```sh
helm template shop ./chart -n shop \
  | kubectl sentinel who-can-read shop-db -n shop -f - --allow sa:shop-api --fail-on-unexpected
```

With `--fail-on-unexpected` it exits with code 3 when anyone unexpected can read the Secret.

## Development

Built with Operator SDK (Go, controller-runtime). Requires Go 1.20+.

```sh
make test               # unit tests and envtest controller tests
make build build-plugin # bin/manager and bin/kubectl-sentinel
make install run        # install the CRD and run the operator against your current kubeconfig
make manifests generate # after changing api/v1alpha1
bash hack/e2e-smoke.sh  # end-to-end checks against a cluster with the operator deployed
```

CI runs the tests, an end-to-end suite on kind, and builds and validates the OLM bundle with
the scorecard. Operator SDK itself has no Windows build: on Windows, use WSL2 or rely on CI
for bundle work.

The diagrams are `.drawio.svg` files: GitHub shows them as images, and
[draw.io](https://www.drawio.com/) (desktop, web or the VS Code extension) opens them as
editable diagrams. They are generated by `python hack/diagrams/generate.py`; edit either
the script or the files.

```
api/v1alpha1/          Sentinel CRD types
internal/controller/   reconciler
internal/access/       who-can-read analysis (shared by operator and plugin)
internal/secaudit/     encryption check and audit findings
cmd/kubectl-sentinel/  kubectl plugin
config/                kustomize manifests, RBAC, samples, OLM bundle base
docs/                  encryption guide, access analysis, diagrams
```

## Web UI (archived)

Earlier versions shipped a React form (`ui/`) that created Sentinels through a proxy holding a
cluster-admin ServiceAccount token, with no authentication and TLS verification disabled. That
is not a safe design for a security operator, so the UI has been removed. The `Sentinel`
resource is the interface: use `kubectl`, Helm or GitOps (Argo CD, Flux). OLM consoles such
as OpenShift's render a form and status view from the bundle's descriptors.

The UI as described in the ICITR 2024 paper remains available at commit
[`919725a`](https://github.com/doodling-rsa/k8s-pro-sentinel/tree/919725a1bf7d5f7c5d8627934c4aeff686cbf840/ui).

## Research

K8s Pro Sentinel was introduced in *K8s Pro Sentinel: Extend Secret Security in Kubernetes
Cluster*, IEEE ICITR 2024. The access analysis described above extends that work.

## License

Copyright 2024. Licensed under the [Apache License, Version 2.0](http://www.apache.org/licenses/LICENSE-2.0).
