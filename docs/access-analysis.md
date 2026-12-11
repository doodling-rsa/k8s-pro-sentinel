# Who can read this Secret?

Sentinel computes every subject (ServiceAccount, User or Group) that can read a Secret,
and how. It is available in two places:

- **The operator.** Each Sentinel's `status.access` holds the counts and up to 20 unexpected
  readers, and an `ExcessReaders` finding is raised when there are any. It is re-checked when
  any Role, RoleBinding, ClusterRole or ClusterRoleBinding changes, and every 10 minutes.
- **The `kubectl sentinel` plugin.** It works on any cluster (the operator is not needed),
  or offline on manifests.

## Paths

| Path | RBAC that opens it | Direct |
|---|---|---|
| `Read` | `get`, `list` or `watch` on `secrets` (all of them, or this one by `resourceNames`) | yes |
| `CreatePod` | `create pods` in the namespace: a new pod can mount the Secret | no |
| `ControlWorkload` | `create`/`update`/`patch` on Deployments, ReplicaSets, StatefulSets, DaemonSets, Jobs, CronJobs or ReplicationControllers | no |
| `ExecIntoPod` | `create` (or legacy `get`) on `pods/exec` for a pod that mounts the Secret or reads it into env | no |
| `EphemeralContainer` | `update`/`patch` on `pods/ephemeralcontainers` for such a pod | no |
| `NodeProxy` | `get`/`create` on `nodes/proxy`, cluster-wide (kubelet API can exec into any pod), when a pod mounts the Secret | no |
| `Impersonate` | `impersonate` on `users` or `groups` cluster-wide, or on a ServiceAccount that can read the Secret | no |
| `ServiceAccountToken` | `create` on `serviceaccounts/token` for a ServiceAccount that can read the Secret | no |
| `EscalateRBAC` | `escalate` plus `create`/`update`/`patch` on `roles` or `clusterroles` | no |
| `BindRole` | `bind` on `roles` or `clusterroles` plus `create` on role bindings | no |

Impersonation and token paths are followed transitively: if a user can impersonate a CI
ServiceAccount that can mint a token for the app's ServiceAccount, and the app's
ServiceAccount can read the Secret, the user is reported, with each hop explained.

`create rolebindings` alone is not reported: Kubernetes refuses to let a subject bind a role
with permissions it does not hold, unless it has `bind` or `escalate`.

## Classes

| Class | Who | Counted as excess |
|---|---|---|
| `Intended` | The subject an Rbac* Sentinel grants access to | no |
| `Allowed` | Subjects in the Sentinel's `spec.allowedReaders`, or `--allow` | no |
| `Platform` | `system:` users and groups, kube-system ServiceAccounts, the Sentinel operator | no |
| `ClusterAdmin` | Subjects whose only access is the `cluster-admin` ClusterRole, cluster-wide | no |
| `Unexpected` | Anyone else, when expected readers are declared | **yes** |
| `Unreviewed` | Anyone else, when no expected readers are declared (CLI without a Sentinel or `--allow`) | yes |

The broad groups `system:authenticated`, `system:unauthenticated`, `system:serviceaccounts`
and `system:serviceaccounts:<namespace>` are never platform: a grant to them reaches every
user or ServiceAccount in them, and makes the finding High.

An application that only *consumes* a Secret (as a volume or environment variables) needs no
RBAC on it: the kubelet fetches it. So for most Secrets the right number of RBAC readers
besides the platform is zero, or the one controller that manages it.

## The finding

`ExcessReaders` is **High** when an unexpected reader can read the Secret through the API
itself, or is a broad group; **Medium** when every unexpected path is indirect. Fix it by
removing the access, or by listing the subject in `spec.allowedReaders` when it is expected:

```yaml
spec:
  secretName: db-credentials
  secretType: RbacSecuredSecret
  serviceAccount: app-reader
  allowedReaders:
  - kind: ServiceAccount
    name: backup
    namespace: tools
```

## kubectl plugin

```sh
make build-plugin            # builds bin/kubectl-sentinel; put it on PATH
kubectl sentinel who-can-read db-credentials -n prod
kubectl sentinel who-can-read db-credentials -n prod -o wide --all
kubectl sentinel who-can-read db-credentials -n prod -o json
```

On a cluster it needs `list` on Roles, RoleBindings, ClusterRoles and ClusterRoleBindings
cluster-wide and on pods in the namespace. A Sentinel governing the Secret supplies the
expected readers; otherwise declare them with `--allow sa:ns/name`, `--allow user:name` or
`--allow group:name`.

Offline, it reads manifests, so a chart can be checked before it is installed or in CI:

```sh
helm template shop ./chart -n shop | kubectl sentinel who-can-read shop-db -n shop -f - \
  --allow sa:shop-api --fail-on-unexpected
```

Exit codes: `0` success, `1` error, `2` usage, `3` unexpected readers found with
`--fail-on-unexpected`. Workloads in manifests contribute their pod templates as pods named
`<kind>/<name>`.

## Limitations

- **RBAC only.** Admission control (Pod Security Admission, Kyverno, Gatekeeper) can block
  some indirect paths, such as creating a pod that mounts the Secret. They are still
  reported, because RBAC permits them; the report is what an attacker could try.
- **Group membership is not expanded.** Kubernetes does not store which users belong to a
  group; groups are reported as subjects.
- **Webhook and Node authorizers are not modelled.** Clusters that authorize through a
  webhook (some managed platforms map cloud IAM this way) can grant access the analysis
  cannot see. The Node authorizer limits kubelets to Secrets of pods on their node.
- **Aggregated ClusterRoles** are read as the API server stores them (with aggregated rules
  filled in). Offline, aggregation is not computed.
- **Other routes outside RBAC**, such as etcd access, node root, or cloud console access,
  are out of scope.
