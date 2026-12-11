#!/usr/bin/env bash
# End-to-end smoke test against a cluster where the operator is already deployed
# (for example kind + `make deploy`). Run from the repository root:
#   hack/e2e-smoke.sh
# It assumes a kubeadm-style cluster without encryption at rest (kind's default),
# where the kube-apiserver pod is visible, so encryption is reported as Disabled.
set -euo pipefail

NS=${NS:-sentinel-e2e}
SA="system:serviceaccount:${NS}:app-reader"
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

kubectl create namespace "$NS" --dry-run=client -o yaml | kubectl apply -f -
k() { kubectl -n "$NS" "$@"; }

echo "--- BaseSecret becomes Ready once its Secret exists"
k create secret generic my-secret-name --from-literal=example-key=example-value
k apply -f config/samples/secops_v1alpha1_sentinel.yaml
k wait sentinel/sentinel-sample --for=condition=Ready --timeout=120s
pass "BaseSecret Ready"

enc=$(k get sentinel sentinel-sample -o jsonpath='{.status.encryptionAtRest}')
[ "$enc" = "Disabled" ] || fail "encryptionAtRest is '$enc', expected Disabled on kind"
pass "encryption at rest detected as Disabled"

k get sentinel sentinel-sample -o jsonpath='{.status.findings[*].type}' | grep -q EncryptionAtRestDisabled \
  || fail "missing EncryptionAtRestDisabled finding"
pass "EncryptionAtRestDisabled finding reported"

echo "--- Secret values in the Sentinel are rejected"
if k apply -f - <<'EOF' 2>/dev/null
apiVersion: secops.kavinduxo.com/v1alpha1
kind: Sentinel
metadata:
  name: plaintext
spec:
  secretName: whatever
  secretType: BaseSecret
  data:
    example-key: should-not-be-stored
EOF
then fail "a Sentinel with spec.data was accepted"; fi
pass "spec.data rejected"

echo "--- Rbac type grants get on exactly one Secret"
k create serviceaccount app-reader
k create secret generic db-credentials --from-literal=example-key=example-value
k apply -f config/samples/secops_v1alpha1_sentinel_rbac.yaml
k wait sentinel/db-credentials --for=condition=RBACReady --timeout=120s
pass "RBACReady"

can() { kubectl auth can-i "$@" -n "$NS" --as="$SA" 2>/dev/null || true; }
[ "$(can get secret/db-credentials)" = "yes" ] || fail "app-reader cannot get its Secret"
[ "$(can get secret/my-secret-name)" = "no" ]  || fail "app-reader can get an unrelated Secret"
[ "$(can list secrets)" = "no" ]               || fail "app-reader can list Secrets"
pass "least privilege: get own Secret only"

echo "--- RbacSecuredSecret is not Ready without encryption at rest"
k wait sentinel/db-credentials --for=condition=EncryptionAtRest=False --timeout=60s
k wait sentinel/db-credentials --for=condition=Ready=False --timeout=60s
pass "EncryptionAtRest=False blocks Ready"

echo "--- RBAC drift is repaired"
k patch role db-credentials-secret-reader --type=json \
  -p='[{"op":"replace","path":"/rules/0/verbs","value":["get","list","watch"]}]'
for _ in $(seq 1 30); do
  verbs=$(k get role db-credentials-secret-reader -o jsonpath='{.rules[0].verbs}')
  [ "$verbs" = '["get"]' ] && break
  sleep 2
done
[ "$verbs" = '["get"]' ] || fail "Role drift not repaired (verbs: $verbs)"
pass "Role drift repaired"

echo "--- Access analysis flags unexpected readers"
k create serviceaccount snoop
k create rolebinding snoop-edit --clusterrole=edit --serviceaccount="${NS}:snoop"
unexpected() { k get sentinel db-credentials -o jsonpath='{.status.access.unexpectedReaders[*].name}'; }
for _ in $(seq 1 30); do unexpected | grep -qw snoop && break; sleep 2; done
unexpected | grep -qw snoop || fail "snoop (edit role) not reported as an unexpected reader"
k get sentinel db-credentials -o jsonpath='{.status.findings[*].type}' | grep -q ExcessReaders   || fail "missing ExcessReaders finding"
[ "$(k get sentinel db-credentials -o jsonpath='{.status.access.intended}')" = "1" ] || fail "intended reader not counted"
unexpected | grep -qw sentinel-operator-controller-manager && fail "the operator's own ServiceAccount was reported"
pass "unexpected reader reported; operator trusted"

k patch sentinel db-credentials --type=merge -p '{"spec":{"allowedReaders":[{"kind":"ServiceAccount","name":"snoop"}]}}'
for _ in $(seq 1 30); do unexpected | grep -qw snoop || break; sleep 2; done
unexpected | grep -qw snoop && fail "snoop still unexpected after being allowed"
pass "allowedReaders accepted"

CLI=${SENTINEL_CLI:-bin/kubectl-sentinel}
if [ -x "$CLI" ]; then
  class=$("$CLI" who-can-read db-credentials -n "$NS" -o json     | jq -r '.readers[] | select(.subject.name=="snoop") | .class')
  [ "$class" = "Allowed" ] || fail "CLI classes snoop as '$class', expected Allowed (from the Sentinel)"
  "$CLI" who-can-read db-credentials -n "$NS"
  pass "kubectl-sentinel who-can-read uses the Sentinel's expected readers"
else
  echo "SKIP: $CLI not built"
fi

echo "--- Deleting the Sentinel removes the RBAC it created"
k delete sentinel db-credentials --wait=true
for _ in $(seq 1 30); do
  k get role db-credentials-secret-reader >/dev/null 2>&1 || break
  sleep 2
done
k get role db-credentials-secret-reader >/dev/null 2>&1 && fail "Role not garbage-collected"
pass "owned RBAC garbage-collected"

echo "All smoke tests passed."
