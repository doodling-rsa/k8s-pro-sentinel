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

// Command kubectl-sentinel is a kubectl plugin that answers "who can read this
// Secret?", against a live cluster or offline against manifests (for example
// `helm template` output). Install it on PATH and run `kubectl sentinel`.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	// Auth plugins (OIDC, cloud providers) for kubeconfigs that use them.
	_ "k8s.io/client-go/plugin/pkg/client/auth"

	secopsv1alpha1 "github.com/kavinduxo/sentinel-operator/api/v1alpha1"
	"github.com/kavinduxo/sentinel-operator/internal/access"
)

// Exit codes.
const (
	exitOK         = 0
	exitError      = 1
	exitUsage      = 2
	exitUnexpected = 3 // --fail-on-unexpected and unexpected readers were found
)

// operatorRoleSuffix names the operator's ClusterRole as deployed by
// config/default; its subjects are the operator itself.
const operatorRoleSuffix = "manager-role"

var sentinelGVR = schema.GroupVersionResource{Group: "secops.kavinduxo.com", Version: "v1alpha1", Resource: "sentinels"}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

const usage = `kubectl sentinel - who can read your Kubernetes Secrets?

Usage:
  kubectl sentinel who-can-read SECRET [flags]

Lists every subject that can read SECRET, directly (get, list, watch) or
indirectly (create pods or workloads that mount it, exec into pods that mount
it, debug containers, nodes/proxy, impersonation, RBAC escalate/bind, minting
ServiceAccount tokens), and classes each as Intended, Allowed, Platform,
ClusterAdmin, Unexpected, or Unreviewed when no intended readers are known.

Flags:
  -n, --namespace NS        namespace of the Secret (default: kubeconfig context, or "default")
  -f, --filename FILE       analyze manifests instead of a cluster (repeatable; "-" for stdin)
  -o, --output FORMAT       table (default), wide (every path) or json
      --all                 also list Platform and ClusterAdmin readers
      --allow SUBJECT       expected reader, e.g. sa:ns/name, user:alice, group:devs (repeatable)
      --fail-on-unexpected  exit with code 3 when unexpected readers are found
      --kubeconfig PATH     kubeconfig file
      --context NAME        kubeconfig context

Against a cluster, a Sentinel governing the Secret supplies the intended and
allowed readers, and the Sentinel operator's ServiceAccount is trusted.
`

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(stdout, usage)
		return exitOK
	}
	switch args[0] {
	case "who-can-read":
		return whoCanRead(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
		return exitUsage
	}
}

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

type options struct {
	namespace, output, kubeconfig, context string
	files, allow                           stringList
	all, failOnUnexpected                  bool
}

func whoCanRead(args []string, stdout, stderr io.Writer) int {
	var o options
	fs := flag.NewFlagSet("who-can-read", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	for _, name := range []string{"n", "namespace"} {
		fs.StringVar(&o.namespace, name, "", "")
	}
	for _, name := range []string{"o", "output"} {
		fs.StringVar(&o.output, name, "table", "")
	}
	for _, name := range []string{"f", "filename"} {
		fs.Var(&o.files, name, "")
	}
	fs.Var(&o.allow, "allow", "")
	fs.BoolVar(&o.all, "all", false, "")
	fs.BoolVar(&o.failOnUnexpected, "fail-on-unexpected", false, "")
	fs.StringVar(&o.kubeconfig, "kubeconfig", "", "")
	fs.StringVar(&o.context, "context", "", "")

	// Accept flags before and after the Secret name, as kubectl does.
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			fmt.Fprintf(stderr, "%v\n\n%s", err, usage)
			return exitUsage
		}
		args = fs.Args()
		if len(args) == 0 {
			break
		}
		positional, args = append(positional, args[0]), args[1:]
	}
	if len(positional) != 1 {
		fmt.Fprintf(stderr, "expected exactly one Secret name\n\n%s", usage)
		return exitUsage
	}
	if o.output != "table" && o.output != "wide" && o.output != "json" {
		fmt.Fprintf(stderr, "unknown output format %q (table, wide, json)\n", o.output)
		return exitUsage
	}
	allowed, err := parseSubjects(o.allow)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}

	var (
		snap   access.Snapshot
		intent *access.Intent
		note   string
	)
	if len(o.files) > 0 {
		if o.namespace == "" {
			o.namespace = "default"
		}
		snap, err = loadFiles(o.namespace, o.files)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return exitError
		}
	} else {
		snap, intent, note, err = loadCluster(context.Background(), &o, positional[0])
		if err != nil {
			fmt.Fprintln(stderr, err)
			return exitError
		}
	}
	// --allow declares the expected readers: anything else is then Unexpected.
	for _, s := range allowed {
		if s.Kind == rbacv1.ServiceAccountKind && s.Namespace == "" {
			s.Namespace = o.namespace
		}
		if intent == nil {
			intent = &access.Intent{}
		}
		intent.Allowed = append(intent.Allowed, s)
		if !intent.Declared {
			note = "" // the "no Sentinel" note no longer applies
		}
		intent.Declared = true
	}

	rep := access.Evaluate(snap, access.Target{Namespace: o.namespace, Name: positional[0]}, intent)
	if o.output == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintln(stderr, err)
			return exitError
		}
	} else {
		printTable(stdout, rep, note, o.output == "wide", o.all)
	}
	if o.failOnUnexpected && len(rep.Unexpected()) > 0 {
		return exitUnexpected
	}
	return exitOK
}

// parseSubjects reads --allow values: sa:ns/name, serviceaccount:ns/name, user:name, group:name.
func parseSubjects(values []string) ([]access.Subject, error) {
	var out []access.Subject
	for _, v := range values {
		kind, name, ok := strings.Cut(v, ":")
		if !ok || name == "" {
			return nil, fmt.Errorf("--allow %q: want sa:namespace/name, user:name or group:name", v)
		}
		switch strings.ToLower(kind) {
		case "sa", "serviceaccount":
			s := access.Subject{Kind: rbacv1.ServiceAccountKind, Name: name}
			if ns, n, ok := strings.Cut(name, "/"); ok {
				s.Namespace, s.Name = ns, n
			}
			out = append(out, s)
		case "user":
			out = append(out, access.Subject{Kind: rbacv1.UserKind, Name: name})
		case "group":
			out = append(out, access.Subject{Kind: rbacv1.GroupKind, Name: name})
		default:
			return nil, fmt.Errorf("--allow %q: unknown subject kind %q", v, kind)
		}
	}
	return out, nil
}

func loadFiles(namespace string, files []string) (access.Snapshot, error) {
	var readers []io.Reader
	for _, f := range files {
		if f == "-" {
			readers = append(readers, os.Stdin)
			continue
		}
		fh, err := os.Open(f)
		if err != nil {
			return access.Snapshot{}, err
		}
		defer fh.Close()
		readers = append(readers, fh)
	}
	snap, _, err := access.LoadManifests(namespace, readers...)
	return snap, err
}

// loadCluster reads RBAC and pods from the cluster, and the intent from a
// Sentinel governing the Secret when there is one.
func loadCluster(ctx context.Context, o *options, secret string) (access.Snapshot, *access.Intent, string, error) {
	var snap access.Snapshot
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if o.kubeconfig != "" {
		rules.ExplicitPath = o.kubeconfig
	}
	cc := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, &clientcmd.ConfigOverrides{CurrentContext: o.context})
	if o.namespace == "" {
		ns, _, err := cc.Namespace()
		if err != nil || ns == "" {
			ns = "default"
		}
		o.namespace = ns
	}
	cfg, err := cc.ClientConfig()
	if err != nil {
		return snap, nil, "", fmt.Errorf("loading kubeconfig: %w", err)
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return snap, nil, "", err
	}

	forbidden := func(err error) error {
		if apierrors.IsForbidden(err) {
			return fmt.Errorf("%w\nwho-can-read needs list on roles, rolebindings, clusterroles and clusterrolebindings cluster-wide, and on pods in %s", err, o.namespace)
		}
		return err
	}
	list := metav1.ListOptions{}
	roles, err := cs.RbacV1().Roles("").List(ctx, list)
	if err != nil {
		return snap, nil, "", forbidden(err)
	}
	clusterRoles, err := cs.RbacV1().ClusterRoles().List(ctx, list)
	if err != nil {
		return snap, nil, "", forbidden(err)
	}
	bindings, err := cs.RbacV1().RoleBindings("").List(ctx, list)
	if err != nil {
		return snap, nil, "", forbidden(err)
	}
	clusterBindings, err := cs.RbacV1().ClusterRoleBindings().List(ctx, list)
	if err != nil {
		return snap, nil, "", forbidden(err)
	}
	pods, err := cs.CoreV1().Pods(o.namespace).List(ctx, list)
	if err != nil {
		return snap, nil, "", forbidden(err)
	}
	snap = access.Snapshot{Roles: roles.Items, ClusterRoles: clusterRoles.Items, RoleBindings: bindings.Items,
		ClusterRoleBindings: clusterBindings.Items, Pods: pods.Items}

	var trusted []access.Subject
	for _, crb := range clusterBindings.Items {
		if strings.HasSuffix(crb.RoleRef.Name, "sentinel-operator-"+operatorRoleSuffix) {
			for _, sub := range crb.Subjects {
				trusted = append(trusted, access.Subject{Kind: sub.Kind, Name: sub.Name, Namespace: sub.Namespace})
			}
		}
	}

	sentinels, err := sentinelsFor(ctx, cfg, o.namespace, secret)
	if err != nil {
		return snap, nil, "", err
	}
	if len(sentinels) > 0 {
		names := make([]string, 0, len(sentinels))
		for _, s := range sentinels {
			names = append(names, s.Name)
		}
		return snap, access.IntentForSentinels(sentinels, trusted...),
			fmt.Sprintf("Expected readers from Sentinel %s.", strings.Join(names, ", ")), nil
	}
	note := "No Sentinel governs this Secret, so expected readers are unknown and other readers are Unreviewed. Declare them with --allow."
	return snap, &access.Intent{Trusted: trusted}, note, nil
}

// sentinelsFor returns the Sentinels governing the Secret. A cluster without
// the Sentinel CRD, or a user who cannot read Sentinels, yields none.
func sentinelsFor(ctx context.Context, cfg *rest.Config, namespace, secret string) ([]secopsv1alpha1.Sentinel, error) {
	dc, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	list, err := dc.Resource(sentinelGVR).Namespace(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) || apierrors.IsForbidden(err) || meta.IsNoMatchError(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("listing Sentinels: %w", err)
	}
	var out []secopsv1alpha1.Sentinel
	for _, item := range list.Items {
		var s secopsv1alpha1.Sentinel
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(item.Object, &s); err != nil {
			return nil, fmt.Errorf("reading Sentinel %s: %w", item.GetName(), err)
		}
		if s.Spec.SecretName == secret {
			out = append(out, s)
		}
	}
	return out, nil
}

func printTable(w io.Writer, rep access.Report, note string, wide, all bool) {
	c := rep.Counts
	fmt.Fprintf(w, "Secret %s/%s: %d readers (%d intended, %d allowed, %d platform, %d cluster-admin, %d unexpected",
		rep.Target.Namespace, rep.Target.Name, len(rep.Readers),
		c[access.ClassIntended], c[access.ClassAllowed], c[access.ClassPlatform], c[access.ClassClusterAdmin], c[access.ClassUnexpected])
	if n := c[access.ClassUnreviewed]; n > 0 {
		fmt.Fprintf(w, ", %d unreviewed", n)
	}
	fmt.Fprintln(w, ")")
	if note != "" {
		fmt.Fprintln(w, note)
	}

	order := []access.Class{access.ClassUnexpected, access.ClassUnreviewed, access.ClassAllowed, access.ClassIntended}
	if all {
		order = append(order, access.ClassClusterAdmin, access.ClassPlatform)
	}
	var shown []access.ClassifiedReader
	for _, class := range order {
		for _, r := range rep.Readers {
			if r.Class == class {
				shown = append(shown, r)
			}
		}
	}
	if len(shown) == 0 {
		fmt.Fprintln(w, "\nNo readers besides platform components and cluster admins (use --all to list them).")
		return
	}

	fmt.Fprintln(w)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "CLASS\tSUBJECT\tACCESS\tHOW")
	for _, r := range shown {
		kind := "indirect"
		if r.Direct() {
			kind = "direct"
		}
		paths := r.Paths
		extra := 0
		if !wide && len(paths) > 1 {
			extra, paths = len(paths)-1, paths[:1]
		}
		for i, p := range paths {
			how := p.String()
			if i == len(paths)-1 && extra > 0 {
				how += fmt.Sprintf(" (+%d more, -o wide)", extra)
			}
			if i == 0 {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.Class, r.Subject, kind, how)
			} else {
				fmt.Fprintf(tw, "\t\t\t%s\n", how)
			}
		}
	}
	tw.Flush()
	if !all {
		if hidden := c[access.ClassPlatform] + c[access.ClassClusterAdmin]; hidden > 0 {
			fmt.Fprintf(w, "\n%d platform and cluster-admin readers hidden (use --all).\n", hidden)
		}
	}
}
