# Encryption at rest and K8s Pro Sentinel

`SecuredSecret`, `RbacSecuredSecret`, `KMSSecuredSecret` and `RbacKMSSecuredSecret` require
the cluster to encrypt Secrets at rest. Encryption at rest is a setting of the
kube-apiserver, so an operator running inside the cluster cannot switch it on. Sentinel
**verifies** it instead and reports the result in each Sentinel's `EncryptionAtRest`
condition and `status.encryptionAtRest`.

## How Sentinel decides

1. If the operator has `SENTINEL_ENCRYPTION_PROVIDER` set (`aescbc`, `aesgcm`, `secretbox`,
   `kms` or `identity`), that is taken as the administrator's statement of the provider.
2. Otherwise it looks for kube-apiserver pods (`component=kube-apiserver` in `kube-system`).
   If one runs with `--encryption-provider-config`, encryption is **Enabled** (provider not
   visible); without it, **Disabled**.
3. If neither is available (managed control planes), the state is **Unknown**. Sentinel
   never reports encryption it cannot see.

| Secret type | Enabled (any) | Enabled (kms) | Disabled | Unknown |
|---|---|---|---|---|
| `SecuredSecret` / `RbacSecuredSecret` | True | True | False | Unknown |
| `KMSSecuredSecret` / `RbacKMSSecuredSecret` | Unknown unless the provider is attested | True | False | Unknown |

To attest the provider, set it on the manager Deployment:

```sh
kubectl -n sentinel-operator-system set env deployment/sentinel-operator-controller-manager SENTINEL_ENCRYPTION_PROVIDER=kms
```

## Turning encryption on

- **Self-managed (kubeadm, kind, minikube, Docker Desktop):** copy
  [encryption-config.template.yaml](encryption-config.template.yaml) to the control-plane
  node (for example `/etc/kubernetes/enc/enc.yaml`), put in a freshly generated key, add
  `--encryption-provider-config=/etc/kubernetes/enc/enc.yaml` and a matching volume mount
  to `/etc/kubernetes/manifests/kube-apiserver.yaml`, then rewrite existing Secrets:
  `kubectl get secrets -A -o json | kubectl replace -f -`.
  Reference: https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/
- **EKS:** envelope encryption with an AWS KMS key (`aws eks associate-encryption-config`).
- **GKE:** application-layer Secrets encryption with Cloud KMS.
- **AKS:** KMS etcd encryption with Azure Key Vault.

On managed clusters, set `SENTINEL_ENCRYPTION_PROVIDER=kms` after enabling it.
