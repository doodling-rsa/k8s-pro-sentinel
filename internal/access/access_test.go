/*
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
*/

package access

import (
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
)

var target = Target{Namespace: "prod", Name: "db"}

func load(t *testing.T, yaml string) Snapshot {
	t.Helper()
	snap, _, err := LoadManifests("prod", strings.NewReader(yaml))
	if err != nil {
		t.Fatalf("loading manifests: %v", err)
	}
	return snap
}

func sa(ns, name string) Subject { return Subject{Kind: "ServiceAccount", Namespace: ns, Name: name} }

// pathKinds maps each reader to the kinds of its paths.
func pathKinds(readers []Reader) map[string][]PathKind {
	out := map[string][]PathKind{}
	for _, r := range readers {
		for _, p := range r.Paths {
			out[r.Subject.String()] = append(out[r.Subject.String()], p.Kind)
		}
	}
	return out
}

func hasPath(t *testing.T, readers []Reader, who Subject, kind PathKind) Path {
	t.Helper()
	for _, r := range readers {
		if r.Subject != who {
			continue
		}
		for _, p := range r.Paths {
			if p.Kind == kind {
				return p
			}
		}
	}
	t.Fatalf("%s has no %s path; readers: %v", who, kind, pathKinds(readers))
	return Path{}
}

func notReader(t *testing.T, readers []Reader, who Subject) {
	t.Helper()
	for _, r := range readers {
		if r.Subject == who {
			t.Fatalf("%s should not be a reader, has %v", who, pathKinds([]Reader{r}))
		}
	}
}

func TestRuleMatching(t *testing.T) {
	rule := func(verbs, groups, resources, names []string) rbacv1.PolicyRule {
		return rbacv1.PolicyRule{Verbs: verbs, APIGroups: groups, Resources: resources, ResourceNames: names}
	}
	core := []string{""}
	tests := []struct {
		name string
		rule rbacv1.PolicyRule
		req  request
		want bool
	}{
		{"exact", rule([]string{"get"}, core, []string{"secrets"}, nil), request{verb: "get", resource: "secrets", name: "db"}, true},
		{"wrong verb", rule([]string{"list"}, core, []string{"secrets"}, nil), request{verb: "get", resource: "secrets"}, false},
		{"wrong group", rule([]string{"get"}, []string{"apps"}, []string{"secrets"}, nil), request{verb: "get", resource: "secrets"}, false},
		{"all wildcards", rule([]string{"*"}, []string{"*"}, []string{"*"}, nil), request{verb: "get", resource: "secrets"}, true},
		{"resource wildcard covers subresource", rule([]string{"create"}, core, []string{"*"}, nil), request{verb: "create", resource: "pods", subresource: "exec"}, true},
		{"*/exec", rule([]string{"create"}, core, []string{"*/exec"}, nil), request{verb: "create", resource: "pods", subresource: "exec"}, true},
		{"pods does not cover pods/exec", rule([]string{"create"}, core, []string{"pods"}, nil), request{verb: "create", resource: "pods", subresource: "exec"}, false},
		{"resourceNames match", rule([]string{"get"}, core, []string{"secrets"}, []string{"db"}), request{verb: "get", resource: "secrets", name: "db"}, true},
		{"resourceNames other", rule([]string{"get"}, core, []string{"secrets"}, []string{"other"}), request{verb: "get", resource: "secrets", name: "db"}, false},
		{"resourceNames vs unnamed request", rule([]string{"create"}, core, []string{"pods"}, []string{"x"}), request{verb: "create", resource: "pods"}, false},
		{"non-resource rule", rbacv1.PolicyRule{Verbs: []string{"get"}, NonResourceURLs: []string{"/healthz"}}, request{verb: "get", resource: "secrets"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ruleAllows(tt.rule, tt.req); got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}

const directYAML = `
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: db-reader}
rules:
- {apiGroups: [""], resources: [secrets], resourceNames: [db], verbs: [get]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: app-db}
subjects: [{kind: ServiceAccount, name: app}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: db-reader}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: other-reader}
rules:
- {apiGroups: [""], resources: [secrets], resourceNames: [other], verbs: [get, list, watch]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: worker-other}
subjects: [{kind: ServiceAccount, name: worker}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: other-reader}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: secret-lister}
rules:
- {apiGroups: [""], resources: [secrets], verbs: [list, watch]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: staging-lister, namespace: staging}
subjects: [{kind: ServiceAccount, name: staging-app, namespace: staging}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: secret-lister}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: everywhere-lister}
subjects: [{kind: ServiceAccount, name: backup, namespace: tools}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: secret-lister}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: dangling}
subjects: [{kind: User, name: ghost}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: does-not-exist}
`

func TestDirectReaders(t *testing.T) {
	readers := Analyze(load(t, directYAML), target)

	p := hasPath(t, readers, sa("prod", "app"), PathRead)
	if strings.Join(p.Verbs, ",") != "get" || p.Grant.Binding != "RoleBinding prod/app-db" || p.Grant.Role != "Role prod/db-reader" {
		t.Fatalf("unexpected path %+v", p)
	}
	notReader(t, readers, sa("prod", "worker"))                 // resourceNames names another Secret
	notReader(t, readers, sa("staging", "staging-app"))         // RoleBinding in another namespace
	notReader(t, readers, Subject{Kind: "User", Name: "ghost"}) // dangling roleRef
	p = hasPath(t, readers, sa("tools", "backup"), PathRead)    // ClusterRoleBinding applies everywhere
	if !p.Grant.ClusterWide || strings.Join(p.Verbs, ",") != "list,watch" {
		t.Fatalf("unexpected path %+v", p)
	}
	if len(readers) != 2 {
		t.Fatalf("expected 2 readers, got %v", pathKinds(readers))
	}
}

const indirectYAML = `
apiVersion: v1
kind: Pod
metadata: {name: api-0}
spec:
  containers: [{name: api, image: x}]
  volumes: [{name: creds, secret: {secretName: db}}]
---
apiVersion: v1
kind: Pod
metadata: {name: unrelated}
spec:
  containers: [{name: x, image: x}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: deployer}
rules:
- {apiGroups: [""], resources: [pods], verbs: [create]}
- {apiGroups: [apps], resources: [deployments], verbs: [create, patch]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: ci-deployer}
subjects: [{kind: ServiceAccount, name: ci}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: deployer}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: exec-api}
rules:
- {apiGroups: [""], resources: [pods/exec], resourceNames: [api-0], verbs: [create]}
- {apiGroups: [""], resources: [pods/ephemeralcontainers], verbs: [patch]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: oncall-exec}
subjects: [{kind: User, name: oncall}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: exec-api}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: exec-unrelated}
rules:
- {apiGroups: [""], resources: [pods/exec], resourceNames: [unrelated], verbs: [create]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: dev-exec}
subjects: [{kind: User, name: dev}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: exec-unrelated}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: node-proxy}
rules:
- {apiGroups: [""], resources: [nodes/proxy], verbs: [get]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: monitoring-proxy}
subjects: [{kind: ServiceAccount, name: scraper, namespace: monitoring}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: node-proxy}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: local-proxy}
subjects: [{kind: User, name: local}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: node-proxy}
`

func TestIndirectPaths(t *testing.T) {
	readers := Analyze(load(t, indirectYAML), target)

	hasPath(t, readers, sa("prod", "ci"), PathCreatePod)
	wl := hasPath(t, readers, sa("prod", "ci"), PathWorkload)
	if wl.Detail != "create/patch deployments.apps" {
		t.Fatalf("workload detail %q", wl.Detail)
	}
	oncall := Subject{Kind: "User", Name: "oncall"}
	if p := hasPath(t, readers, oncall, PathExec); p.Detail != "pod api-0" {
		t.Fatalf("exec detail %q", p.Detail)
	}
	hasPath(t, readers, oncall, PathEphemeral)
	notReader(t, readers, Subject{Kind: "User", Name: "dev"}) // can only exec into a pod without the Secret
	hasPath(t, readers, sa("monitoring", "scraper"), PathNodeProxy)
	notReader(t, readers, Subject{Kind: "User", Name: "local"}) // nodes are cluster-scoped: a RoleBinding grants nothing

	for _, r := range readers {
		if r.Direct() {
			t.Fatalf("%s should only have indirect paths", r.Subject)
		}
	}
}

func TestExecNeedsAPodThatMountsTheSecret(t *testing.T) {
	yaml := strings.Replace(indirectYAML, "volumes: [{name: creds, secret: {secretName: db}}]", "volumes: []", 1)
	readers := Analyze(load(t, yaml), target)
	notReader(t, readers, Subject{Kind: "User", Name: "oncall"})
	notReader(t, readers, sa("monitoring", "scraper"))
}

const transitiveYAML = `
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: db-reader}
rules:
- {apiGroups: [""], resources: [secrets], resourceNames: [db], verbs: [get]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: app-db}
subjects: [{kind: ServiceAccount, name: app}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: db-reader}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: token-app}
rules:
- {apiGroups: [""], resources: [serviceaccounts/token], resourceNames: [app], verbs: [create]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: ci-token}
subjects: [{kind: ServiceAccount, name: ci}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: token-app}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: impersonate-ci}
rules:
- {apiGroups: [""], resources: [serviceaccounts], resourceNames: [ci], verbs: [impersonate]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: dev-impersonate}
subjects: [{kind: User, name: dev}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: impersonate-ci}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: token-other}
rules:
- {apiGroups: [""], resources: [serviceaccounts/token], resourceNames: [nobody], verbs: [create]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: x-token}
subjects: [{kind: User, name: x}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: token-other}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: impersonator}
rules:
- {apiGroups: [""], resources: [users, groups], verbs: [impersonate]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: support-impersonate}
subjects: [{kind: Group, name: support}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: impersonator}
`

func TestTransitivePaths(t *testing.T) {
	readers := Analyze(load(t, transitiveYAML), target)

	tok := hasPath(t, readers, sa("prod", "ci"), PathToken)
	if tok.Via == nil || *tok.Via != sa("prod", "app") {
		t.Fatalf("token path should go via app: %+v", tok)
	}
	// dev -> impersonate ci -> token for app -> read: found only by iterating to a fixpoint.
	imp := hasPath(t, readers, Subject{Kind: "User", Name: "dev"}, PathImpersonate)
	if imp.Via == nil || *imp.Via != sa("prod", "ci") {
		t.Fatalf("impersonation should go via ci: %+v", imp)
	}
	notReader(t, readers, Subject{Kind: "User", Name: "x"})
	if p := hasPath(t, readers, Subject{Kind: "Group", Name: "support"}, PathImpersonate); p.Detail != "any users or groups" {
		t.Fatalf("detail %q", p.Detail)
	}
}

const escalationYAML = `
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: role-editor}
rules:
- {apiGroups: [rbac.authorization.k8s.io], resources: [roles], verbs: [update, escalate]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: a}
subjects: [{kind: User, name: escalator}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: role-editor}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: binder}
rules:
- {apiGroups: [rbac.authorization.k8s.io], resources: [clusterroles], verbs: [bind]}
- {apiGroups: [rbac.authorization.k8s.io], resources: [rolebindings], verbs: [create]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: b}
subjects: [{kind: User, name: binder}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: binder}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: binding-creator}
rules:
- {apiGroups: [rbac.authorization.k8s.io], resources: [rolebindings], verbs: [create]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: c}
subjects: [{kind: User, name: creator}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: binding-creator}
`

func TestEscalationPaths(t *testing.T) {
	readers := Analyze(load(t, escalationYAML), target)
	hasPath(t, readers, Subject{Kind: "User", Name: "escalator"}, PathEscalate)
	hasPath(t, readers, Subject{Kind: "User", Name: "binder"}, PathBind)
	// create rolebindings alone is safe: RBAC prevents binding roles you do not hold.
	notReader(t, readers, Subject{Kind: "User", Name: "creator"})
}

const classifyYAML = `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: cluster-admin}
rules:
- {apiGroups: ["*"], resources: ["*"], verbs: ["*"]}
- {nonResourceURLs: ["*"], verbs: ["*"]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: cluster-admin}
subjects: [{kind: Group, name: "system:masters"}, {kind: Group, name: "kubeadm:cluster-admins"}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: reader}
rules:
- {apiGroups: [""], resources: [secrets], verbs: [get]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: readers}
subjects:
- {kind: ServiceAccount, name: generic-garbage-collector, namespace: kube-system}
- {kind: Group, name: "system:authenticated"}
- {kind: ServiceAccount, name: app, namespace: prod}
- {kind: ServiceAccount, name: backup, namespace: tools}
- {kind: ServiceAccount, name: sentinel, namespace: sentinel-system}
- {kind: User, name: mallory}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: reader}
`

func TestClassify(t *testing.T) {
	snap := load(t, classifyYAML)
	intent := &Intent{
		Intended: []Subject{sa("prod", "app")},
		Allowed:  []Subject{sa("tools", "backup")},
		Trusted:  []Subject{sa("sentinel-system", "sentinel")},
		Declared: true,
	}
	rep := Evaluate(snap, target, intent)
	got := map[string]Class{}
	for _, r := range rep.Readers {
		got[r.Subject.String()] = r.Class
	}
	want := map[string]Class{
		"Group system:masters":                                 ClassPlatform,
		"Group kubeadm:cluster-admins":                         ClassClusterAdmin,
		"ServiceAccount kube-system/generic-garbage-collector": ClassPlatform,
		"Group system:authenticated":                           ClassUnexpected,
		"ServiceAccount prod/app":                              ClassIntended,
		"ServiceAccount tools/backup":                          ClassAllowed,
		"ServiceAccount sentinel-system/sentinel":              ClassPlatform,
		"User mallory":                                         ClassUnexpected,
	}
	for who, c := range want {
		if got[who] != c {
			t.Errorf("%s: got %q, want %q", who, got[who], c)
		}
	}
	if len(got) != len(want) {
		t.Errorf("readers %v", got)
	}
	if n := len(rep.Unexpected()); n != 2 || rep.Counts[ClassUnexpected] != 2 {
		t.Errorf("expected 2 unexpected, got %d (%v)", n, rep.Counts)
	}
	if !IsBroadGroup(Subject{Kind: "Group", Name: "system:authenticated"}) || !IsBroadGroup(Subject{Kind: "Group", Name: "system:serviceaccounts:prod"}) {
		t.Error("broad groups not recognized")
	}

	// Trusted subjects apply even when expected readers are not declared.
	rep = Evaluate(snap, target, &Intent{Trusted: []Subject{sa("sentinel-system", "sentinel")}})
	for _, r := range rep.Readers {
		switch r.Subject.String() {
		case "ServiceAccount sentinel-system/sentinel":
			if r.Class != ClassPlatform {
				t.Errorf("trusted operator: got %q, want Platform", r.Class)
			}
		case "User mallory":
			if r.Class != ClassUnreviewed {
				t.Errorf("undeclared intent: got %q, want Unreviewed", r.Class)
			}
		}
	}

	// Without an intent, non-platform readers are Unreviewed rather than Unexpected.
	rep = Evaluate(snap, target, nil)
	for _, r := range rep.Readers {
		if r.Subject.String() == "User mallory" && r.Class != ClassUnreviewed {
			t.Errorf("mallory: got %q, want Unreviewed", r.Class)
		}
		if r.Subject.String() == "ServiceAccount sentinel-system/sentinel" && r.Class != ClassUnreviewed {
			t.Errorf("untrusted operator SA: got %q, want Unreviewed", r.Class)
		}
	}
}

func TestLoadManifests(t *testing.T) {
	yaml := `
apiVersion: v1
kind: List
items:
- apiVersion: rbac.authorization.k8s.io/v1
  kind: Role
  metadata: {name: r}
  rules: [{apiGroups: [""], resources: [secrets], verbs: [get]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  metadata: {name: rb}
  subjects: [{kind: ServiceAccount, name: app}]
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: r}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: other}
spec:
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      containers:
      - name: web
        image: x
        envFrom: [{secretRef: {name: db}}]
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: things.example.com}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: cfg}
---
# empty document
`
	snap, stats, err := LoadManifests("prod", strings.NewReader(yaml))
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Roles) != 1 || snap.Roles[0].Namespace != "prod" || len(snap.RoleBindings) != 1 {
		t.Fatalf("roles/bindings not loaded with default namespace: %+v", snap)
	}
	if len(snap.Pods) != 1 || snap.Pods[0].Name != "deployment/web" || snap.Pods[0].Namespace != "other" {
		t.Fatalf("deployment template not loaded as a pod: %+v", snap.Pods)
	}
	if got := PodsMountingSecret(snap.Pods, Target{Namespace: "other", Name: "db"}); len(got) != 1 {
		t.Fatalf("envFrom not detected: %v", got)
	}
	if stats.Objects != 3 || stats.Skipped != 2 {
		t.Fatalf("stats %+v", stats)
	}
	hasPath(t, Analyze(snap, target), sa("prod", "app"), PathRead)
}

func TestPathStrings(t *testing.T) {
	via := sa("prod", "app")
	g := Grant{Binding: "RoleBinding prod/x", Role: "Role prod/y"}
	for _, tc := range []struct {
		p    Path
		want string
	}{
		{Path{Kind: PathRead, Verbs: []string{"get", "list"}, Grant: g}, "get, list on the Secret via RoleBinding prod/x -> Role prod/y"},
		{Path{Kind: PathToken, Via: &via, Grant: g}, "create a token for ServiceAccount prod/app via RoleBinding prod/x -> Role prod/y"},
		{Path{Kind: PathExec, Detail: "pod api-0", Grant: g}, "exec into pod api-0 via RoleBinding prod/x -> Role prod/y"},
	} {
		if got := tc.p.String(); got != tc.want {
			t.Errorf("got %q, want %q", got, tc.want)
		}
	}
}
