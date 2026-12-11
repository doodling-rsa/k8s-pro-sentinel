# K8s Pro Sentinel: Kubernetes Security Operator
<div align="center">
<img src="docs/images/pro-logo.png">
</div>

[![CI](https://github.com/doodling-rsa/k8s-pro-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/doodling-rsa/k8s-pro-sentinel/actions/workflows/ci.yml)

## Table of Contents

- [Introduction](#introduction)
- [Features](#features)
- [How a Sentinel works](#how-a-sentinel-works)
  - [Who can read this Secret?](#who-can-read-this-secret)
  - [Running the tests](#running-the-tests)
- [Getting Started](#getting-started)
- [Web UI (archived)](#web-ui-archived)
- [Contributing](#contributing)
- [License](#license)

## Introduction

K8s Pro Sentinel is a powerful Kubernetes security operator designed to bolster the security of your Kubernetes clusters. It functions as a vigilant sentinel, continuously monitoring, auditing, and securing your cluster's resources, ensuring that your applications and infrastructure adhere to the highest security standards.

## Features

- **Automated Security Checks:** K8s Pro Sentinel automates a wide range of security checks, including RBAC policy analysis, secrets management, and more.

- **Comprehensive Auditing:** Gain deep insights into the security status of your cluster through detailed audit logs and reports. Easily track security violations and their resolution.

- **RBAC Best Practices:** Ensure that your Kubernetes Role-Based Access Control (RBAC) configurations adhere to best practices, minimizing the risk of unauthorized access.

- **Secrets Management:** Safeguard sensitive information by monitoring secrets usage and ensuring compliance with security policies.

## How a Sentinel works

A `Sentinel` **governs an existing Secret** in its namespace. It never carries the secret
value: values placed in a custom resource would be stored in etcd without encryption at
rest, so `spec.data` is rejected by the API server.

```sh
kubectl create serviceaccount app-reader
kubectl create secret generic db-credentials --from-literal=password=change-me
kubectl apply -f config/samples/secops_v1alpha1_sentinel_rbac.yaml
kubectl get sentinels
kubectl get sentinel db-credentials -o yaml   # conditions and audit findings
```

| `secretType` | What the operator does |
|---|---|
| `BaseSecret` | Audits the Secret |
| `RbacBaseSecret` | + grants one subject `get` on **only this Secret** (Role with `resourceNames`) |
| `SecuredSecret` / `RbacSecuredSecret` | + requires encryption at rest |
| `KMSSecuredSecret` / `RbacKMSSecuredSecret` | + requires a KMS encryption provider |

For Rbac types, set `serviceAccount` (the subject name) and optionally `subjectKind`
(`ServiceAccount`, the default, or `User`), `role` and `roleBinding` (both default to
`<sentinel-name>-secret-reader`). The operator repairs drift in the Role and RoleBinding,
refuses to take over ones it did not create, and removes them when no longer needed.

Encryption at rest is a kube-apiserver setting the operator cannot switch on from inside the
cluster; it **verifies** it and reports `Enabled`, `Disabled` or `Unknown`. See
[docs/encryption/README.md](docs/encryption/README.md).

Status conditions: `Ready`, `SecretFound`, `RBACReady`, `EncryptionAtRest`.
Audit findings (`status.findings`), re-checked every 10 minutes and on every Secret change:

| Finding | Severity |
|---|---|
| `PlaintextInLastAppliedAnnotation`: created with client-side `kubectl apply`, values copied into an annotation | High |
| `EncryptionAtRestDisabled` | High |
| `ExposedAsEnvVar`: a pod reads the Secret through environment variables | Medium |
| `ExcessReaders`: subjects beyond the intended ones can read the Secret (High if directly or via a broad group) | High / Medium |
| `NotRotated`: unmodified for over 90 days | Low |
| `EncryptionAtRestUnknown` | Info |

### Who can read this Secret?

Sentinel finds every subject that can read a Secret, directly (`get`, `list`, `watch`) or
indirectly: creating pods or workloads that mount it, exec into pods that use it, debug
containers, `nodes/proxy`, impersonation, RBAC escalation, and minting ServiceAccount tokens.
Readers beyond the intended subject, `spec.allowedReaders`, Kubernetes components and
cluster-admin are reported in `status.access` and as an `ExcessReaders` finding.

The same analysis is available as a kubectl plugin, on any cluster or offline on manifests:

```sh
make build-plugin
kubectl sentinel who-can-read db-credentials -n prod
helm template ./chart | kubectl sentinel who-can-read db -n prod -f - --fail-on-unexpected
```

See [docs/access-analysis.md](docs/access-analysis.md) for the paths, classes and limitations.

### Running the tests

```sh
make test              # unit tests (internal/secaudit) and envtest controller tests
bash hack/e2e-smoke.sh # end-to-end checks against a kind cluster with the operator deployed
```

## Getting Started

### Prerequisites

Before getting started with K8s Pro Sentinel, ensure you have the following prerequisites:

- Kubernetes Cluster
- Kubectl (Kubernetes CLI) installed
- [Optional] Docker (for building custom images)

### Installation

1. Clone the K8s Pro Sentinel repository:

   ```sh
   git clone https://github.com/doodling-rsa/k8s-pro-sentinel.git

**Note:** Your controller will automatically use the current context in your kubeconfig file (i.e. whatever cluster `kubectl cluster-info` shows).

### Running on the cluster
1. Install Instances of Custom Resources:

```sh
kubectl apply -f config/samples/
```

2. Build and push your image to the location specified by `IMG`:

```sh
make docker-build docker-push IMG=<some-registry>/sentinel-operator:tag
```

3. Deploy the controller to the cluster with the image specified by `IMG`:

```sh
make deploy IMG=<some-registry>/sentinel-operator:tag
```

### Uninstall CRDs
To delete the CRDs from the cluster:

```sh
make uninstall
```

### Undeploy controller
UnDeploy the controller from the cluster:

```sh
make undeploy
```

## Web UI (archived)

Earlier versions shipped a React form (`ui/`) that created Sentinels through a proxy holding a
cluster-admin ServiceAccount token, with no authentication and TLS verification disabled. That
is not a safe design for a security operator, and creating a Sentinel is now a short manifest,
so the UI has been removed. The `Sentinel` resource is the interface: use `kubectl`, Helm or
GitOps (Argo CD, Flux). OLM consoles such as OpenShift's render a form and status view from
the bundle's descriptors.

The UI as described in the ICITR 2024 paper remains available at commit
[`919725a`](https://github.com/doodling-rsa/k8s-pro-sentinel/tree/919725a1bf7d5f7c5d8627934c4aeff686cbf840/ui).
Planned replacements are read-only: Prometheus metrics for audit findings and a
`kubectl sentinel report` command.

## Contributing
// TODO(user): Add detailed information on how you would like others to contribute to this project

### How it works
This project aims to follow the Kubernetes [Operator pattern](https://kubernetes.io/docs/concepts/extend-kubernetes/operator/).

It uses [Controllers](https://kubernetes.io/docs/concepts/architecture/controller/),
which provide a reconcile function responsible for synchronizing resources until the desired state is reached on the cluster.

### Test It Out
1. Install the CRDs into the cluster:

```sh
make install
```

2. Run your controller (this will run in the foreground, so switch to a new terminal if you want to leave it running):

```sh
make run
```

**NOTE:** You can also run this in one step by running: `make install run`

### Modifying the API definitions
If you are editing the API definitions, generate the manifests such as CRs or CRDs using:

```sh
make manifests
```

**NOTE:** Run `make --help` for more information on all potential `make` targets

More information can be found via the [Kubebuilder Documentation](https://book.kubebuilder.io/introduction.html)

## License

Copyright 2024.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.

