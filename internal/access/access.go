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

// Package access answers "who can read this Secret?" from a snapshot of a
// cluster's RBAC objects and pods. It finds direct readers (get, list, watch)
// and subjects that can reach the Secret's contents indirectly: creating pods
// or workloads that mount it, exec into pods that already mount it, debug
// containers, the kubelet API through nodes/proxy, impersonation, RBAC
// escalation, and minting tokens of ServiceAccounts that can read it.
//
// The analysis is static and conservative: it reports what RBAC permits.
// Admission control (Pod Security, policy engines) may block some indirect
// paths in practice; they are still reported, because RBAC alone allows them.
package access

import (
	"fmt"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
)

// Subject is an RBAC subject: a ServiceAccount, User or Group.
type Subject struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
}

func (s Subject) String() string {
	if s.Kind == rbacv1.ServiceAccountKind {
		return fmt.Sprintf("ServiceAccount %s/%s", s.Namespace, s.Name)
	}
	return fmt.Sprintf("%s %s", s.Kind, s.Name)
}

func subjectFrom(s rbacv1.Subject, bindingNamespace string) Subject {
	out := Subject{Kind: s.Kind, Name: s.Name}
	if s.Kind == rbacv1.ServiceAccountKind {
		out.Namespace = s.Namespace
		if out.Namespace == "" {
			out.Namespace = bindingNamespace
		}
	}
	return out
}

// PathKind is how a subject reaches the Secret.
type PathKind string

const (
	// PathRead: get, list or watch on the Secret itself.
	PathRead PathKind = "Read"
	// PathCreatePod: create pods in the namespace, and mount the Secret into one.
	PathCreatePod PathKind = "CreatePod"
	// PathWorkload: create or modify a workload whose pod template can mount the Secret.
	PathWorkload PathKind = "ControlWorkload"
	// PathExec: exec into a running pod that already mounts the Secret.
	PathExec PathKind = "ExecIntoPod"
	// PathEphemeral: add a debug container to a pod that mounts the Secret.
	PathEphemeral PathKind = "EphemeralContainer"
	// PathNodeProxy: the kubelet API through nodes/proxy, which allows exec into any pod.
	PathNodeProxy PathKind = "NodeProxy"
	// PathImpersonate: act as another subject that can read the Secret, or as any user or group.
	PathImpersonate PathKind = "Impersonate"
	// PathEscalate: edit a role it is bound to beyond its own permissions (escalate verb).
	PathEscalate PathKind = "EscalateRBAC"
	// PathBind: bind itself to any role (bind verb plus create role bindings).
	PathBind PathKind = "BindRole"
	// PathToken: mint a token for a ServiceAccount that can read the Secret.
	PathToken PathKind = "ServiceAccountToken"
)

// Grant is the binding and role a permission comes from.
type Grant struct {
	// Binding is "RoleBinding <ns>/<name>" or "ClusterRoleBinding <name>".
	Binding string `json:"binding"`
	// Role is "Role <ns>/<name>" or "ClusterRole <name>".
	Role string `json:"role"`
	// ClusterWide is true for ClusterRoleBindings.
	ClusterWide bool `json:"clusterWide,omitempty"`
}

func (g Grant) String() string { return g.Binding + " -> " + g.Role }

// Path is one way a subject can read the Secret.
type Path struct {
	Kind PathKind `json:"kind"`
	// Verbs are the RBAC verbs that make the path possible.
	Verbs []string `json:"verbs,omitempty"`
	Grant Grant    `json:"grant"`
	// Via is the reader subject this path goes through (impersonation, tokens).
	Via *Subject `json:"via,omitempty"`
	// Detail adds specifics, such as the pods that mount the Secret.
	Detail string `json:"detail,omitempty"`
}

// Direct reports whether the path reads the Secret through the API itself.
func (p Path) Direct() bool { return p.Kind == PathRead }

func (p Path) String() string {
	var what string
	switch p.Kind {
	case PathRead:
		what = strings.Join(p.Verbs, ", ") + " on the Secret"
	case PathCreatePod:
		what = "create pods (can mount the Secret)"
	case PathWorkload:
		what = p.Detail + " (pod template can mount the Secret)"
	case PathExec:
		what = "exec into " + p.Detail
	case PathEphemeral:
		what = "add a debug container to " + p.Detail
	case PathNodeProxy:
		what = "nodes/proxy (kubelet exec into any pod)"
	case PathImpersonate:
		if p.Via != nil {
			what = "impersonate " + p.Via.String()
		} else {
			what = "impersonate " + p.Detail
		}
	case PathEscalate:
		what = "escalate and edit roles"
	case PathBind:
		what = "bind roles and create role bindings"
	case PathToken:
		what = "create a token for " + p.Via.String()
	default:
		what = string(p.Kind)
	}
	return fmt.Sprintf("%s via %s", what, p.Grant)
}

// Reader is a subject that can read the Secret, with every path that allows it.
type Reader struct {
	Subject Subject `json:"subject"`
	Paths   []Path  `json:"paths"`
}

// Direct reports whether the reader can read the Secret through the API itself.
func (r Reader) Direct() bool {
	for _, p := range r.Paths {
		if p.Direct() {
			return true
		}
	}
	return false
}

// Snapshot is the cluster state the analysis reads. RoleBindings and Roles
// from every namespace are needed for impersonation and token paths.
type Snapshot struct {
	Roles               []rbacv1.Role
	ClusterRoles        []rbacv1.ClusterRole
	RoleBindings        []rbacv1.RoleBinding
	ClusterRoleBindings []rbacv1.ClusterRoleBinding
	// Pods in the target namespace (others are ignored).
	Pods []corev1.Pod
}

// Target is the Secret being analyzed.
type Target struct {
	Namespace string
	Name      string
}

// binding is a resolved RoleBinding or ClusterRoleBinding.
type binding struct {
	subjects []Subject
	rules    []rbacv1.PolicyRule
	grant    Grant
	// namespace the permissions apply in; "" for cluster-wide.
	namespace string
}

func (b binding) appliesIn(ns string) bool { return b.namespace == "" || b.namespace == ns }

func (s Snapshot) resolve() []binding {
	roles := map[string]rbacv1.Role{}
	for _, r := range s.Roles {
		roles[r.Namespace+"/"+r.Name] = r
	}
	clusterRoles := map[string]rbacv1.ClusterRole{}
	for _, r := range s.ClusterRoles {
		clusterRoles[r.Name] = r
	}

	var out []binding
	for _, rb := range s.RoleBindings {
		b := binding{namespace: rb.Namespace, grant: Grant{Binding: "RoleBinding " + rb.Namespace + "/" + rb.Name}}
		switch rb.RoleRef.Kind {
		case "Role":
			r, ok := roles[rb.Namespace+"/"+rb.RoleRef.Name]
			if !ok {
				continue
			}
			b.rules, b.grant.Role = r.Rules, "Role "+rb.Namespace+"/"+r.Name
		case "ClusterRole":
			r, ok := clusterRoles[rb.RoleRef.Name]
			if !ok {
				continue
			}
			b.rules, b.grant.Role = r.Rules, "ClusterRole "+r.Name
		default:
			continue
		}
		for _, sub := range rb.Subjects {
			b.subjects = append(b.subjects, subjectFrom(sub, rb.Namespace))
		}
		out = append(out, b)
	}
	for _, crb := range s.ClusterRoleBindings {
		r, ok := clusterRoles[crb.RoleRef.Name]
		if crb.RoleRef.Kind != "ClusterRole" || !ok {
			continue
		}
		b := binding{rules: r.Rules, grant: Grant{
			Binding: "ClusterRoleBinding " + crb.Name, Role: "ClusterRole " + r.Name, ClusterWide: true}}
		for _, sub := range crb.Subjects {
			b.subjects = append(b.subjects, subjectFrom(sub, ""))
		}
		out = append(out, b)
	}
	return out
}

// workloads whose pod templates can mount a Secret.
var workloads = []struct{ group, resource string }{
	{"apps", "deployments"}, {"apps", "replicasets"}, {"apps", "statefulsets"}, {"apps", "daemonsets"},
	{"batch", "jobs"}, {"batch", "cronjobs"}, {"", "replicationcontrollers"},
}

// Analyze returns every subject that can read the target Secret, sorted by subject.
func Analyze(s Snapshot, t Target) []Reader {
	bindings := s.resolve()
	mounting := PodsMountingSecret(s.Pods, t)
	acc := newAccumulator()

	for _, b := range bindings {
		if !b.appliesIn(t.Namespace) {
			continue
		}
		for _, p := range directAndLocalPaths(b, t, mounting) {
			for _, sub := range b.subjects {
				acc.add(sub, p)
			}
		}
	}

	transitive(acc, bindings)
	return acc.readers()
}

// directAndLocalPaths are the paths a single binding opens on its own.
func directAndLocalPaths(b binding, t Target, mounting []string) []Path {
	var paths []Path
	rules := b.rules

	if verbs := allowedVerbs(rules, []string{"get", "list", "watch"}, request{resource: "secrets", name: t.Name}); len(verbs) > 0 {
		paths = append(paths, Path{Kind: PathRead, Verbs: verbs, Grant: b.grant})
	}

	if allows(rules, request{verb: "create", resource: "pods"}) {
		paths = append(paths, Path{Kind: PathCreatePod, Verbs: []string{"create"}, Grant: b.grant})
	}

	var wl []string
	var wlVerbs []string
	for _, w := range workloads {
		verbs := allowedVerbs(rules, []string{"create", "update", "patch"}, request{group: w.group, resource: w.resource})
		if len(verbs) == 0 {
			continue
		}
		name := w.resource
		if w.group != "" {
			name += "." + w.group
		}
		wl = append(wl, strings.Join(verbs, "/")+" "+name)
		wlVerbs = mergeStrings(wlVerbs, verbs)
	}
	if len(wl) > 0 {
		paths = append(paths, Path{Kind: PathWorkload, Verbs: wlVerbs, Grant: b.grant, Detail: strings.Join(wl, ", ")})
	}

	if len(mounting) > 0 {
		var execPods, debugPods []string
		for _, pod := range mounting {
			if allows(rules, request{verb: "create", resource: "pods", subresource: "exec", name: pod}) ||
				allows(rules, request{verb: "get", resource: "pods", subresource: "exec", name: pod}) {
				execPods = append(execPods, pod)
			}
			if allows(rules, request{verb: "update", resource: "pods", subresource: "ephemeralcontainers", name: pod}) ||
				allows(rules, request{verb: "patch", resource: "pods", subresource: "ephemeralcontainers", name: pod}) {
				debugPods = append(debugPods, pod)
			}
		}
		if len(execPods) > 0 {
			paths = append(paths, Path{Kind: PathExec, Verbs: []string{"create"}, Grant: b.grant, Detail: podList(execPods)})
		}
		if len(debugPods) > 0 {
			paths = append(paths, Path{Kind: PathEphemeral, Verbs: []string{"patch"}, Grant: b.grant, Detail: podList(debugPods)})
		}
		if b.namespace == "" && (allows(rules, request{verb: "get", resource: "nodes", subresource: "proxy"}) ||
			allows(rules, request{verb: "create", resource: "nodes", subresource: "proxy"})) {
			paths = append(paths, Path{Kind: PathNodeProxy, Verbs: []string{"get", "create"}, Grant: b.grant})
		}
	}

	const rbacGroup = rbacv1.GroupName
	roleKinds := []string{"roles", "clusterroles"}
	bindingKinds := []string{"rolebindings"}
	if b.namespace == "" {
		bindingKinds = append(bindingKinds, "clusterrolebindings")
	}
	anyOf := func(verb string, resources []string) bool {
		for _, res := range resources {
			if allows(rules, request{verb: verb, group: rbacGroup, resource: res}) {
				return true
			}
		}
		return false
	}
	if anyOf("escalate", roleKinds) && (anyOf("update", roleKinds) || anyOf("patch", roleKinds) || anyOf("create", roleKinds)) {
		paths = append(paths, Path{Kind: PathEscalate, Verbs: []string{"escalate"}, Grant: b.grant})
	}
	if anyOf("bind", roleKinds) && anyOf("create", bindingKinds) {
		paths = append(paths, Path{Kind: PathBind, Verbs: []string{"bind", "create"}, Grant: b.grant})
	}

	// Users and groups are cluster-scoped, so only cluster-wide grants let a subject impersonate them.
	if b.namespace == "" {
		var who []string
		for _, res := range []string{"users", "groups"} {
			if all, _ := namesAllowed(rules, request{verb: "impersonate", resource: res}); all {
				who = append(who, res)
			}
		}
		if len(who) > 0 {
			paths = append(paths, Path{Kind: PathImpersonate, Verbs: []string{"impersonate"}, Grant: b.grant,
				Detail: "any " + strings.Join(who, " or ")})
		}
	}
	return paths
}

// saCapability is permission to act as ServiceAccounts in a namespace ("" = all).
type saCapability struct {
	kind      PathKind
	subjects  []Subject
	namespace string
	all       bool
	names     map[string]bool
	grant     Grant
}

func (c saCapability) covers(sa Subject) bool {
	if sa.Kind != rbacv1.ServiceAccountKind || (c.namespace != "" && c.namespace != sa.Namespace) {
		return false
	}
	return c.all || c.names[sa.Name]
}

// transitive adds impersonation and token paths: a subject that can act as a
// ServiceAccount that reads the Secret can read it too. Repeated until stable.
func transitive(acc *accumulator, bindings []binding) {
	var caps []saCapability
	for _, b := range bindings {
		for _, c := range []struct {
			kind PathKind
			req  request
		}{
			{PathImpersonate, request{verb: "impersonate", resource: "serviceaccounts"}},
			{PathToken, request{verb: "create", resource: "serviceaccounts", subresource: "token"}},
		} {
			all, names := namesAllowed(b.rules, c.req)
			if !all && len(names) == 0 {
				continue
			}
			set := map[string]bool{}
			for _, n := range names {
				set[n] = true
			}
			caps = append(caps, saCapability{kind: c.kind, subjects: b.subjects, namespace: b.namespace, all: all, names: set, grant: b.grant})
		}
	}
	if len(caps) == 0 {
		return
	}
	for i := 0; i < 10; i++ {
		changed := false
		for _, reader := range acc.readers() {
			for _, c := range caps {
				if !c.covers(reader.Subject) {
					continue
				}
				via := reader.Subject
				for _, sub := range c.subjects {
					if sub == via {
						continue
					}
					verbs := []string{"impersonate"}
					if c.kind == PathToken {
						verbs = []string{"create"}
					}
					if acc.add(sub, Path{Kind: c.kind, Verbs: verbs, Grant: c.grant, Via: &via}) {
						changed = true
					}
				}
			}
		}
		if !changed {
			return
		}
	}
}

// PodsMountingSecret returns the names of pods in the target namespace that
// can see the Secret's contents: as a volume, a projected volume source, or
// environment variables.
func PodsMountingSecret(pods []corev1.Pod, t Target) []string {
	var out []string
	for i := range pods {
		p := &pods[i]
		if p.Namespace != "" && p.Namespace != t.Namespace {
			continue
		}
		if podReferencesSecret(p, t.Name) {
			out = append(out, p.Name)
		}
	}
	sort.Strings(out)
	return out
}

func podReferencesSecret(p *corev1.Pod, name string) bool {
	for _, v := range p.Spec.Volumes {
		if v.Secret != nil && v.Secret.SecretName == name {
			return true
		}
		if v.Projected != nil {
			for _, src := range v.Projected.Sources {
				if src.Secret != nil && src.Secret.Name == name {
					return true
				}
			}
		}
	}
	env := func(e []corev1.EnvVar, ef []corev1.EnvFromSource) bool {
		for _, x := range e {
			if x.ValueFrom != nil && x.ValueFrom.SecretKeyRef != nil && x.ValueFrom.SecretKeyRef.Name == name {
				return true
			}
		}
		for _, x := range ef {
			if x.SecretRef != nil && x.SecretRef.Name == name {
				return true
			}
		}
		return false
	}
	for _, c := range p.Spec.InitContainers {
		if env(c.Env, c.EnvFrom) {
			return true
		}
	}
	for _, c := range p.Spec.Containers {
		if env(c.Env, c.EnvFrom) {
			return true
		}
	}
	for _, c := range p.Spec.EphemeralContainers {
		if env(c.Env, c.EnvFrom) {
			return true
		}
	}
	return false
}

// accumulator collects readers and de-duplicates their paths.
type accumulator struct {
	byKey map[Subject]*Reader
	seen  map[Subject]map[string]bool
}

func newAccumulator() *accumulator {
	return &accumulator{byKey: map[Subject]*Reader{}, seen: map[Subject]map[string]bool{}}
}

// add records a path and reports whether it was new.
func (a *accumulator) add(s Subject, p Path) bool {
	key := p.String()
	if a.seen[s][key] {
		return false
	}
	if a.seen[s] == nil {
		a.seen[s] = map[string]bool{}
		a.byKey[s] = &Reader{Subject: s}
	}
	a.seen[s][key] = true
	a.byKey[s].Paths = append(a.byKey[s].Paths, p)
	return true
}

func (a *accumulator) readers() []Reader {
	out := make([]Reader, 0, len(a.byKey))
	for _, r := range a.byKey {
		paths := append([]Path(nil), r.Paths...)
		sort.SliceStable(paths, func(i, j int) bool {
			if paths[i].Direct() != paths[j].Direct() {
				return paths[i].Direct()
			}
			return paths[i].String() < paths[j].String()
		})
		out = append(out, Reader{Subject: r.Subject, Paths: paths})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Subject.String() < out[j].Subject.String() })
	return out
}

func podList(pods []string) string {
	const max = 3
	if len(pods) == 1 {
		return "pod " + pods[0]
	}
	if len(pods) <= max {
		return "pods " + strings.Join(pods, ", ")
	}
	return fmt.Sprintf("pods %s and %d more", strings.Join(pods[:max], ", "), len(pods)-max)
}

func mergeStrings(a, b []string) []string {
	set := map[string]bool{}
	for _, x := range a {
		set[x] = true
	}
	for _, x := range b {
		if !set[x] {
			a = append(a, x)
			set[x] = true
		}
	}
	return a
}
