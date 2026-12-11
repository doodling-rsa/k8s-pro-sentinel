"""Generate the README diagrams as editable .drawio.svg files.

    python hack/diagrams/generate.py

Writes docs/diagrams/{architecture,reconcile-workflow,access-analysis}.drawio.svg.
Open them in draw.io to edit; if you change layout or text here instead,
re-run this script.
"""

from __future__ import annotations

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from drawio import Diagram  # noqa: E402

OUT = pathlib.Path(__file__).resolve().parents[2] / "docs" / "diagrams"


def architecture() -> Diagram:
    d = Diagram("architecture", 1240, 640, title="Architecture")
    cx = 360  # cluster left edge
    ax = cx + 30  # API server column
    ox = ax + 345  # operator inner column
    mw = 210  # module width
    iw = mw * 2 + 10  # inner width of the operator

    d.node("actor", ["Platform engineer", "kubectl · Helm · GitOps"], 30, 90, 200, 64, kind="actor")
    d.node("cli", ["kubectl sentinel", "who-can-read", "table · JSON · exit code 3"], 30, 380, 200, 76, kind="cli")
    d.node("manifests", ["Rendered manifests", "helm template · kustomize"], 30, 530, 200, 60, kind="actor")

    d.node("cluster", ["Kubernetes cluster"], cx, 30, ox + iw + 55 - cx, 590, shape="group", kind="group")
    d.node("api", ["Kubernetes API server", "", "Sentinels", "Secrets", "Roles · RoleBindings",
                   "ClusterRoles · ClusterRoleBindings", "Pods (incl. kube-apiserver)"],
           ax, 80, 240, 380, kind="k8s")
    d.node("etcd", ["etcd", "Secrets, encrypted at rest", "when the API server is set up"], ax, 520, 240, 70, kind="store")

    d.node("operator", ["Sentinel operator (controller-manager)"], ox - 25, 70, iw + 50, 420, shape="group", kind="opgroup")
    d.node("reconciler", ["Reconciler", "on Sentinel, Secret and RBAC changes · every 10 min"], ox, 105, iw, 56, kind="op")
    d.node("rbac", ["RBAC manager", "Role: get on this Secret only", "RoleBinding to intended subject"],
           ox, 190, mw, 84, kind="op")
    d.node("enc", ["Encryption verifier", "attested provider, or", "kube-apiserver flags"], ox + mw + 10, 190, mw, 84, kind="op")
    d.node("audit", ["Secret audit", "plaintext annotation · env vars", "rotation age"], ox, 300, mw, 84, kind="op")
    d.node("access", ["Access analyzer", "direct + indirect paths", "classify every reader"], ox + mw + 10, 300, mw, 84, kind="op")
    d.node("status", ["Sentinel status", "conditions · findings · access summary"], ox, 412, iw, 56, kind="op")

    d.node("view", ["kubectl get sentinels · OLM console",
                    "Ready · Encryption · Unexpected Readers · findings"], ox, 530, iw, 60, kind="out")

    left = (mw / 2) / iw
    right = (mw + 10 + mw / 2) / iw
    d.edge("actor", "api", "right", "left", "apply Secret + Sentinel", dst_frac=(122 - 80) / 380)
    d.edge("cli", "api", "right", "left", "list RBAC + pods", dst_frac=(418 - 80) / 380)
    d.edge("manifests", "cli", "top", "bottom", "-f (offline)")
    d.edge("api", "etcd", "bottom", "top", "persist")
    d.edge("api", "reconciler", "right", "left", "watch", src_frac=(133 - 80) / 380)
    d.edge("reconciler", "rbac", "bottom", "top", src_frac=left)
    d.edge("reconciler", "enc", "bottom", "top", src_frac=right)
    d.edge("rbac", "audit", "bottom", "top")
    d.edge("enc", "access", "bottom", "top")
    d.edge("audit", "status", "bottom", "top", dst_frac=left)
    d.edge("access", "status", "bottom", "top", dst_frac=right)
    d.edge("status", "api", "left", "right", "RBAC + status", dst_frac=(440 - 80) / 380)
    d.edge("status", "view", "bottom", "top", "kubectl get / describe")
    return d


def reconcile_workflow() -> Diagram:
    d = Diagram("reconcile-workflow", 900, 1210, title="Reconcile workflow")
    x, w = 170, 340  # main column
    side_x, side_w = 600, 260

    d.node("start", ["Event", "Sentinel, Secret or RBAC change · 10-min timer"], x, 30, w, 56, shape="pill", kind="actor")
    d.node("get", ["Get the Sentinel"], x, 120, w, 44, kind="op")
    d.node("deleted", ["Being deleted?"], x + 70, 196, 200, 80, shape="diamond", kind="decision", bold_first=False)
    d.node("gc", ["Done", "owned Role and RoleBinding are", "garbage-collected via owner refs"],
           side_x, 200, side_w, 72, kind="actor")
    d.node("secret", ["Get the governed Secret"], x, 310, w, 44, kind="op")
    d.node("exists", ["Secret exists?"], x + 70, 386, 200, 80, shape="diamond", kind="decision", bold_first=False)
    d.node("missing", ["SecretFound = False", "audit skipped · re-check in 30 s"], side_x, 395, side_w, 62, kind="warn")
    d.node("rbac", ["Reconcile RBAC (Rbac* types)", "Role: get on this Secret only",
                    "RoleBinding to the intended subject",
                    "repair drift · never take over others' objects"], x, 500, w, 92, kind="op")
    d.node("enc", ["Verify encryption at rest", "attested provider → kube-apiserver flag → Unknown",
                   "Secured* / KMS* types must be satisfied"], x, 626, w, 76, kind="op")
    d.node("audit", ["Audit the Secret", "plaintext in last-applied · env-var exposure",
                     "rotation age · encryption state"], x, 736, w, 76, kind="op")
    d.node("access", ["Analyze who can read it", "RBAC + pods → paths → classify",
                      "ExcessReaders if anyone unexpected"], x, 846, w, 76, kind="op")
    d.node("ready", ["Ready = SecretFound ∧ RBACReady", "∧ EncryptionAtRest"], x, 956, w, 60, kind="op", bold_first=False)
    d.node("write", ["Write status", "conditions · findings · access summary"], x, 1050, w, 56, kind="out")
    d.node("end", ["Requeue in 10 minutes"], x, 1140, w, 44, shape="pill", kind="actor")

    d.edge("start", "get", "bottom", "top")
    d.edge("get", "deleted", "bottom", "top")
    d.edge("deleted", "gc", "right", "left", "yes")
    d.edge("deleted", "secret", "bottom", "top", "no")
    d.edge("secret", "exists", "bottom", "top")
    d.edge("exists", "missing", "right", "left", "no")
    d.edge("exists", "rbac", "bottom", "top", "yes")
    d.edge("missing", "rbac", "bottom", "right", dst_frac=0.5)
    d.edge("rbac", "enc", "bottom", "top")
    d.edge("enc", "audit", "bottom", "top")
    d.edge("audit", "access", "bottom", "top")
    d.edge("access", "ready", "bottom", "top")
    d.edge("ready", "write", "bottom", "top")
    d.edge("write", "end", "bottom", "top")
    return d


def access_analysis() -> Diagram:
    y, h, w, gap = 150, 120, 180, 30
    d = Diagram("access-analysis", int(30 + 5 * (w + gap) + w + 30), 360, title="Access analysis")

    def col(i: int) -> float:
        return 30 + i * (w + gap)

    d.node("snapshot", ["Snapshot", "Roles · ClusterRoles", "RoleBindings", "ClusterRoleBindings",
                        "Pods in the namespace"], col(0), y, w, h, kind="k8s")
    d.node("sources", ["Live cluster API", "or manifests (-f)"], col(0), 40, w, 56, kind="actor")
    d.node("resolve", ["Resolve bindings", "binding → role rules", "scope: namespace", "or whole cluster"],
           col(1), y, w, h, kind="op")
    d.node("paths", ["Find paths", "Read · CreatePod", "ControlWorkload · Exec", "Ephemeral · NodeProxy",
                     "Escalate · Bind"], col(2), y, w, h, kind="op")
    d.node("chains", ["Follow chains", "impersonate or mint a", "token for a reader",
                      "ServiceAccount", "repeat until stable"], col(3), y, w, h, kind="op")
    d.node("classify", ["Classify readers", "Intended · Allowed", "Platform · ClusterAdmin",
                        "Unexpected"], col(4), y, w, h, kind="op")
    d.node("intent", ["Expected readers", "Sentinel subject +", "allowedReaders · --allow"], col(4), 30, w, 76, kind="actor")
    d.node("operator", ["Operator", "status.access", "ExcessReaders finding"], col(5), 110, w, 76, kind="out")
    d.node("cli", ["kubectl sentinel", "table · JSON", "exit 3 if unexpected"], col(5), 234, w, 76, kind="cli")

    d.edge("sources", "snapshot", "bottom", "top")
    d.edge("snapshot", "resolve", "right", "left")
    d.edge("resolve", "paths", "right", "left")
    d.edge("paths", "chains", "right", "left")
    d.edge("chains", "classify", "right", "left")
    d.edge("intent", "classify", "bottom", "top")
    d.edge("classify", "operator", "right", "left", src_frac=0.3, dst_frac=(y + h * 0.3 - 110) / 76)
    d.edge("classify", "cli", "right", "left", src_frac=0.7, dst_frac=(y + h * 0.7 - 234) / 76)
    return d


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    problems = []
    for d in (architecture(), reconcile_workflow(), access_analysis()):
        problems += d.check()
        path = OUT / f"{d.name}.drawio.svg"
        path.write_text(d.svg(), encoding="utf-8", newline="\n")
        print(f"wrote {path.relative_to(OUT.parents[1])}")
    for p in problems:
        print("warning:", p, file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
