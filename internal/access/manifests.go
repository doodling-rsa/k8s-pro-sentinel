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
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/kubernetes/scheme"
)

// LoadStats counts what LoadManifests read.
type LoadStats struct {
	Objects int
	// Skipped counts documents of kinds the analysis does not use.
	Skipped int
}

// LoadManifests reads multi-document YAML or JSON (for example `helm template`
// output) into a Snapshot. Objects without a namespace are placed in
// defaultNamespace. Workloads (Deployments, StatefulSets, DaemonSets,
// ReplicaSets, Jobs, CronJobs) contribute their pod templates as pods named
// "<kind>/<name>", so exec and debug paths into them are found.
func LoadManifests(defaultNamespace string, inputs ...io.Reader) (Snapshot, LoadStats, error) {
	var snap Snapshot
	var stats LoadStats
	decode := scheme.Codecs.UniversalDeserializer()

	for _, in := range inputs {
		dec := utilyaml.NewYAMLOrJSONDecoder(in, 4096)
		for {
			var raw runtime.RawExtension
			if err := dec.Decode(&raw); err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				return snap, stats, err
			}
			doc := bytes.TrimSpace(raw.Raw)
			if len(doc) == 0 || string(doc) == "null" {
				continue
			}
			if err := addDocument(&snap, &stats, decode, doc, defaultNamespace); err != nil {
				return snap, stats, err
			}
		}
	}
	return snap, stats, nil
}

func addDocument(snap *Snapshot, stats *LoadStats, decode runtime.Decoder, doc []byte, ns string) error {
	obj, _, err := decode.Decode(doc, nil, nil)
	if err != nil {
		if runtime.IsNotRegisteredError(err) || strings.Contains(err.Error(), "Object 'Kind' is missing") {
			stats.Skipped++ // CRDs and other kinds the scheme does not know
			return nil
		}
		return fmt.Errorf("decoding %s: %w", firstLine(doc), err)
	}
	if list, ok := obj.(*corev1.List); ok {
		for _, item := range list.Items {
			if err := addDocument(snap, stats, decode, item.Raw, ns); err != nil {
				return err
			}
		}
		return nil
	}

	setNS := func(m *metav1.ObjectMeta) {
		if m.Namespace == "" {
			m.Namespace = ns
		}
	}
	templatePod := func(kind string, m metav1.ObjectMeta, spec corev1.PodTemplateSpec) {
		setNS(&m)
		snap.Pods = append(snap.Pods, corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: kind + "/" + m.Name, Namespace: m.Namespace},
			Spec:       spec.Spec,
		})
	}

	stats.Objects++
	switch o := obj.(type) {
	case *rbacv1.Role:
		setNS(&o.ObjectMeta)
		snap.Roles = append(snap.Roles, *o)
	case *rbacv1.ClusterRole:
		snap.ClusterRoles = append(snap.ClusterRoles, *o)
	case *rbacv1.RoleBinding:
		setNS(&o.ObjectMeta)
		snap.RoleBindings = append(snap.RoleBindings, *o)
	case *rbacv1.ClusterRoleBinding:
		snap.ClusterRoleBindings = append(snap.ClusterRoleBindings, *o)
	case *corev1.Pod:
		setNS(&o.ObjectMeta)
		snap.Pods = append(snap.Pods, *o)
	case *appsv1.Deployment:
		templatePod("deployment", o.ObjectMeta, o.Spec.Template)
	case *appsv1.StatefulSet:
		templatePod("statefulset", o.ObjectMeta, o.Spec.Template)
	case *appsv1.DaemonSet:
		templatePod("daemonset", o.ObjectMeta, o.Spec.Template)
	case *appsv1.ReplicaSet:
		templatePod("replicaset", o.ObjectMeta, o.Spec.Template)
	case *batchv1.Job:
		templatePod("job", o.ObjectMeta, o.Spec.Template)
	case *batchv1.CronJob:
		templatePod("cronjob", o.ObjectMeta, o.Spec.JobTemplate.Spec.Template)
	default:
		stats.Objects--
		stats.Skipped++
	}
	return nil
}

func firstLine(doc []byte) string {
	s := string(doc)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 60 {
		s = s[:60] + "..."
	}
	return fmt.Sprintf("%q", s)
}
