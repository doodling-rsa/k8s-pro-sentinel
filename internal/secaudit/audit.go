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
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/kavinduxo/sentinel-operator/internal/access"
)

// Severities, highest first.
const (
	SeverityHigh   = "High"
	SeverityMedium = "Medium"
	SeverityLow    = "Low"
	SeverityInfo   = "Info"
)

// Finding types.
const (
	FindingPlaintextInLastApplied = "PlaintextInLastAppliedAnnotation"
	FindingExposedAsEnvVar        = "ExposedAsEnvVar"
	FindingEncryptionDisabled     = "EncryptionAtRestDisabled"
	FindingEncryptionUnknown      = "EncryptionAtRestUnknown"
	FindingStale                  = "NotRotated"
	FindingExcessReaders          = "ExcessReaders"
)

// LastAppliedAnnotation is written by client-side `kubectl apply`.
const LastAppliedAnnotation = "kubectl.kubernetes.io/last-applied-configuration"

// DefaultMaxAge is how long a Secret may go unmodified before NotRotated.
const DefaultMaxAge = 90 * 24 * time.Hour

// Finding is one audit result.
type Finding struct {
	Type     string
	Severity string
	Message  string
}

// Input is everything the audit looks at.
type Input struct {
	Secret *corev1.Secret
	// Pods are the pods in the Secret's namespace.
	Pods       []corev1.Pod
	Encryption Encryption
	Now        time.Time
	MaxAge     time.Duration
	// Access is the classified result of the access analysis, when available.
	Access *access.Report
}

// Audit returns findings for the Secret, highest severity first.
func Audit(in Input) []Finding {
	var out []Finding
	s := in.Secret

	if PlaintextInLastApplied(s) {
		out = append(out, Finding{FindingPlaintextInLastApplied, SeverityHigh,
			fmt.Sprintf("Secret %s was created with client-side `kubectl apply`; the %s annotation holds a copy of its values, readable by anyone who can read the Secret's metadata and kept even after the values change. Recreate it with `kubectl create secret` or server-side apply.", s.Name, LastAppliedAnnotation)})
	}

	if pods := PodsUsingSecretAsEnv(in.Pods, s.Name); len(pods) > 0 {
		out = append(out, Finding{FindingExposedAsEnvVar, SeverityMedium,
			fmt.Sprintf("Secret %s is injected as environment variables into pod(s) %s. Environment variables leak through logs, crash dumps and child processes, and do not update on rotation; mount it as a volume instead.", s.Name, summarize(pods, 5))})
	}

	switch in.Encryption.State {
	case EncryptionDisabled:
		out = append(out, Finding{FindingEncryptionDisabled, SeverityHigh,
			"Encryption at rest is off: " + in.Encryption.Source + "."})
	case EncryptionUnknown:
		out = append(out, Finding{FindingEncryptionUnknown, SeverityInfo,
			"Encryption at rest could not be determined: " + in.Encryption.Source + "."})
	}

	maxAge := in.MaxAge
	if maxAge <= 0 {
		maxAge = DefaultMaxAge
	}
	if last := LastModified(s); !last.IsZero() && in.Now.Sub(last) > maxAge {
		out = append(out, Finding{FindingStale, SeverityLow,
			fmt.Sprintf("Secret %s has not been modified for %d days (limit %d); rotate it.", s.Name, int(in.Now.Sub(last).Hours()/24), int(maxAge.Hours()/24))})
	}

	if in.Access != nil {
		if f, ok := excessReadersFinding(s.Name, in.Access.Unexpected()); ok {
			out = append(out, f)
		}
	}

	rank := map[string]int{SeverityHigh: 0, SeverityMedium: 1, SeverityLow: 2, SeverityInfo: 3}
	sort.SliceStable(out, func(i, j int) bool { return rank[out[i].Severity] < rank[out[j].Severity] })
	return out
}

// PlaintextInLastApplied reports whether the last-applied annotation carries
// non-empty data or stringData.
func PlaintextInLastApplied(s *corev1.Secret) bool {
	raw, ok := s.Annotations[LastAppliedAnnotation]
	if !ok || raw == "" {
		return false
	}
	var obj struct {
		Data       map[string]any `json:"data"`
		StringData map[string]any `json:"stringData"`
	}
	if err := json.Unmarshal([]byte(raw), &obj); err != nil {
		// Unparseable: be conservative and flag it if it mentions values at all.
		return strings.Contains(raw, `"data"`) || strings.Contains(raw, `"stringData"`)
	}
	return len(obj.Data) > 0 || len(obj.StringData) > 0
}

// PodsUsingSecretAsEnv returns the names of pods that read the Secret through
// env valueFrom or envFrom, in any container, init or ephemeral container.
func PodsUsingSecretAsEnv(pods []corev1.Pod, secretName string) []string {
	var names []string
	for _, p := range pods {
		if podUsesSecretAsEnv(&p, secretName) {
			names = append(names, p.Name)
		}
	}
	sort.Strings(names)
	return names
}

func podUsesSecretAsEnv(p *corev1.Pod, secretName string) bool {
	check := func(env []corev1.EnvVar, envFrom []corev1.EnvFromSource) bool {
		for _, e := range env {
			if e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil && e.ValueFrom.SecretKeyRef.Name == secretName {
				return true
			}
		}
		for _, ef := range envFrom {
			if ef.SecretRef != nil && ef.SecretRef.Name == secretName {
				return true
			}
		}
		return false
	}
	for _, c := range p.Spec.InitContainers {
		if check(c.Env, c.EnvFrom) {
			return true
		}
	}
	for _, c := range p.Spec.Containers {
		if check(c.Env, c.EnvFrom) {
			return true
		}
	}
	for _, c := range p.Spec.EphemeralContainers {
		if check(c.Env, c.EnvFrom) {
			return true
		}
	}
	return false
}

// LastModified is the latest time any manager wrote the Secret, from
// managedFields, falling back to the creation time.
func LastModified(s *corev1.Secret) time.Time {
	last := s.CreationTimestamp.Time
	for _, mf := range s.ManagedFields {
		if mf.Time != nil && mf.Time.Time.After(last) {
			last = mf.Time.Time
		}
	}
	return last
}

func summarize(items []string, max int) string {
	if len(items) <= max {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(items[:max], ", "), len(items)-max)
}

// excessReadersFinding reports subjects that can read the Secret but are not
// expected to. It is High when any of them reads it through the API itself or
// is a broad group (such as every authenticated user), Medium otherwise.
func excessReadersFinding(secret string, unexpected []access.ClassifiedReader) (Finding, bool) {
	if len(unexpected) == 0 {
		return Finding{}, false
	}
	severity := SeverityMedium
	for _, r := range unexpected {
		if r.Direct() || access.IsBroadGroup(r.Subject) {
			severity = SeverityHigh
			break
		}
	}
	const max = 3
	var parts []string
	for i, r := range unexpected {
		if i == max {
			parts = append(parts, fmt.Sprintf("and %d more", len(unexpected)-max))
			break
		}
		parts = append(parts, fmt.Sprintf("%s (%s)", r.Subject, r.Paths[0]))
	}
	return Finding{FindingExcessReaders, severity,
		fmt.Sprintf("%d subject(s) can read Secret %s beyond its intended readers: %s. Remove that access, or list the subject in spec.allowedReaders if it is expected.",
			len(unexpected), secret, strings.Join(parts, "; "))}, true
}
