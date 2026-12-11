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

package secaudit

import (
	"reflect"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/kavinduxo/sentinel-operator/internal/access"
)

func apiServerPod(args ...string) corev1.Pod {
	return corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "kube-apiserver-node1", Namespace: "kube-system"},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{
			Name:    "kube-apiserver",
			Command: append([]string{"kube-apiserver"}, args...),
		}}},
	}
}

func TestDetectEncryption(t *testing.T) {
	tests := []struct {
		name     string
		attested string
		pods     []corev1.Pod
		want     EncryptionState
		provider string
	}{
		{"attested kms", "kms", nil, EncryptionEnabled, "kms"},
		{"attested case-insensitive", " AESCBC ", nil, EncryptionEnabled, "aescbc"},
		{"attested identity means off", "identity", nil, EncryptionDisabled, "identity"},
		{"attested unknown provider", "rot13", nil, EncryptionUnknown, ""},
		{"attestation beats pod", "kms", []corev1.Pod{apiServerPod()}, EncryptionEnabled, "kms"},
		{"no api server visible", "", nil, EncryptionUnknown, ""},
		{"flag present", "", []corev1.Pod{apiServerPod("--secure-port=6443", "--encryption-provider-config=/etc/kubernetes/enc/enc.yaml")}, EncryptionEnabled, ""},
		{"flag as separate arg", "", []corev1.Pod{apiServerPod("--encryption-provider-config", "/etc/enc.yaml")}, EncryptionEnabled, ""},
		{"flag absent", "", []corev1.Pod{apiServerPod("--secure-port=6443")}, EncryptionDisabled, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := DetectEncryption(tt.attested, tt.pods)
			if got.State != tt.want || got.Provider != tt.provider {
				t.Fatalf("got %s/%q, want %s/%q (%s)", got.State, got.Provider, tt.want, tt.provider, got.Source)
			}
			if got.Source == "" {
				t.Fatal("Source must explain the result")
			}
		})
	}
}

func TestRequirementMet(t *testing.T) {
	yes, no := true, false
	enabled := Encryption{State: EncryptionEnabled}
	kms := Encryption{State: EncryptionEnabled, Provider: "kms"}
	aes := Encryption{State: EncryptionEnabled, Provider: "aescbc"}
	off := Encryption{State: EncryptionDisabled}
	unknown := Encryption{State: EncryptionUnknown}

	tests := []struct {
		name string
		r    Requirement
		e    Encryption
		want *bool
	}{
		{"none always met", RequireNone, off, &yes},
		{"encryption enabled", RequireEncryption, enabled, &yes},
		{"encryption off", RequireEncryption, off, &no},
		{"encryption unknown", RequireEncryption, unknown, nil},
		{"kms with kms", RequireKMS, kms, &yes},
		{"kms with aescbc", RequireKMS, aes, &no},
		{"kms with unknown provider", RequireKMS, enabled, nil},
		{"kms off", RequireKMS, off, &no},
		{"kms unknown", RequireKMS, unknown, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := RequirementMet(tt.r, tt.e)
			if (got == nil) != (tt.want == nil) || (got != nil && *got != *tt.want) {
				t.Fatalf("got %v, want %v", deref(got), deref(tt.want))
			}
		})
	}
}

func deref(b *bool) any {
	if b == nil {
		return nil
	}
	return *b
}

func TestPlaintextInLastApplied(t *testing.T) {
	tests := []struct {
		name string
		ann  map[string]string
		want bool
	}{
		{"no annotation", nil, false},
		{"data present", map[string]string{LastAppliedAnnotation: `{"apiVersion":"v1","kind":"Secret","data":{"example-key":"ZXhhbXBsZQ=="}}`}, true},
		{"stringData present", map[string]string{LastAppliedAnnotation: `{"kind":"Secret","stringData":{"example-key":"example"}}`}, true},
		{"metadata only", map[string]string{LastAppliedAnnotation: `{"kind":"Secret","metadata":{"name":"x"}}`}, false},
		{"empty data", map[string]string{LastAppliedAnnotation: `{"kind":"Secret","data":{}}`}, false},
		{"unparseable mentioning data", map[string]string{LastAppliedAnnotation: `{"data": broken`}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "s", Annotations: tt.ann}}
			if got := PlaintextInLastApplied(s); got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestPodsUsingSecretAsEnv(t *testing.T) {
	envRef := corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "b-env"}, Spec: corev1.PodSpec{Containers: []corev1.Container{{
		Env: []corev1.EnvVar{{Name: "EXAMPLE", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
			LocalObjectReference: corev1.LocalObjectReference{Name: "db"}, Key: "example-key"}}}},
	}}}}
	envFrom := corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "a-envfrom"}, Spec: corev1.PodSpec{InitContainers: []corev1.Container{{
		EnvFrom: []corev1.EnvFromSource{{SecretRef: &corev1.SecretEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "db"}}}},
	}}}}
	volume := corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "c-volume"}, Spec: corev1.PodSpec{
		Volumes:    []corev1.Volume{{Name: "v", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "db"}}}},
		Containers: []corev1.Container{{Name: "c"}},
	}}
	other := corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "d-other"}, Spec: corev1.PodSpec{Containers: []corev1.Container{{
		EnvFrom: []corev1.EnvFromSource{{SecretRef: &corev1.SecretEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "other"}}}},
	}}}}

	got := PodsUsingSecretAsEnv([]corev1.Pod{envRef, envFrom, volume, other}, "db")
	if want := []string{"a-envfrom", "b-env"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestAudit(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	old := metav1.NewTime(now.Add(-200 * 24 * time.Hour))
	recentWrite := metav1.NewTime(now.Add(-24 * time.Hour))

	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
		Name: "db", CreationTimestamp: old,
		Annotations: map[string]string{LastAppliedAnnotation: `{"data":{"example-key":"ZXhhbXBsZQ=="}}`},
	}}
	pods := []corev1.Pod{{ObjectMeta: metav1.ObjectMeta{Name: "app"}, Spec: corev1.PodSpec{Containers: []corev1.Container{{
		EnvFrom: []corev1.EnvFromSource{{SecretRef: &corev1.SecretEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "db"}}}},
	}}}}}

	got := Audit(Input{Secret: secret, Pods: pods, Encryption: Encryption{State: EncryptionUnknown, Source: "x"}, Now: now})
	var types []string
	for _, f := range got {
		types = append(types, f.Type)
	}
	want := []string{FindingPlaintextInLastApplied, FindingExposedAsEnvVar, FindingStale, FindingEncryptionUnknown}
	if !reflect.DeepEqual(types, want) {
		t.Fatalf("got %v, want %v (sorted by severity)", types, want)
	}

	// A recent write (rotation) clears NotRotated; a clean Secret on an encrypted cluster has no findings.
	clean := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "db", CreationTimestamp: old,
		ManagedFields: []metav1.ManagedFieldsEntry{{Manager: "kubectl", Time: &recentWrite}}}}
	if got := Audit(Input{Secret: clean, Encryption: Encryption{State: EncryptionEnabled}, Now: now}); len(got) != 0 {
		t.Fatalf("expected no findings, got %+v", got)
	}

	off := Audit(Input{Secret: clean, Encryption: Encryption{State: EncryptionDisabled, Source: "flag absent"}, Now: now})
	if len(off) != 1 || off[0].Type != FindingEncryptionDisabled || off[0].Severity != SeverityHigh {
		t.Fatalf("expected one High EncryptionAtRestDisabled finding, got %+v", off)
	}
}

func TestExcessReadersFinding(t *testing.T) {
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "db", CreationTimestamp: metav1.Now()}}
	grant := access.Grant{Binding: "RoleBinding prod/x", Role: "Role prod/x"}
	reader := func(kind, name string, class access.Class, pk access.PathKind) access.ClassifiedReader {
		return access.ClassifiedReader{Class: class, Reader: access.Reader{
			Subject: access.Subject{Kind: kind, Name: name, Namespace: "prod"},
			Paths:   []access.Path{{Kind: pk, Verbs: []string{"get"}, Grant: grant}},
		}}
	}
	audit := func(readers ...access.ClassifiedReader) []Finding {
		return Audit(Input{Secret: secret, Encryption: Encryption{State: EncryptionEnabled}, Now: time.Now(),
			Access: &access.Report{Readers: readers}})
	}

	if got := audit(reader("ServiceAccount", "app", access.ClassIntended, access.PathRead)); len(got) != 0 {
		t.Fatalf("intended reader only: expected no findings, got %+v", got)
	}

	got := audit(reader("ServiceAccount", "ci", access.ClassUnexpected, access.PathCreatePod))
	if len(got) != 1 || got[0].Type != FindingExcessReaders || got[0].Severity != SeverityMedium {
		t.Fatalf("indirect only: want one Medium ExcessReaders, got %+v", got)
	}
	if !strings.Contains(got[0].Message, "ServiceAccount prod/ci (create pods") || !strings.Contains(got[0].Message, "spec.allowedReaders") {
		t.Fatalf("message: %s", got[0].Message)
	}

	got = audit(reader("ServiceAccount", "ci", access.ClassUnexpected, access.PathCreatePod),
		reader("ServiceAccount", "snoop", access.ClassUnreviewed, access.PathRead))
	if got[0].Severity != SeverityHigh || !strings.HasPrefix(got[0].Message, "2 subject(s)") {
		t.Fatalf("direct reader: want High covering 2, got %+v", got)
	}

	got = audit(reader("Group", "system:authenticated", access.ClassUnexpected, access.PathCreatePod))
	if got[0].Severity != SeverityHigh {
		t.Fatalf("broad group: want High, got %+v", got)
	}

	many := []access.ClassifiedReader{}
	for _, n := range []string{"a", "b", "c", "d", "e"} {
		many = append(many, reader("User", n, access.ClassUnexpected, access.PathCreatePod))
	}
	if got = audit(many...); !strings.Contains(got[0].Message, "and 2 more") {
		t.Fatalf("truncation: %s", got[0].Message)
	}
}
