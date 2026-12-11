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

// Package secaudit holds the cluster-independent logic the Sentinel operator
// uses to judge how a Secret is protected: encryption-at-rest detection and
// audit findings. It has no client calls, so it can be tested without a cluster.
package secaudit

import (
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
)

// EncryptionState is what the operator could determine about encryption at rest.
type EncryptionState string

const (
	EncryptionEnabled  EncryptionState = "Enabled"
	EncryptionDisabled EncryptionState = "Disabled"
	EncryptionUnknown  EncryptionState = "Unknown"
)

// Providers an administrator can attest to through ProviderEnvVar.
var knownProviders = map[string]bool{
	"aescbc": true, "aesgcm": true, "secretbox": true, "kms": true, "identity": true,
}

// ProviderEnvVar lets a cluster administrator state which encryption provider
// the API server uses, for clusters where the operator cannot inspect the
// API server (managed control planes such as EKS, GKE and AKS).
const ProviderEnvVar = "SENTINEL_ENCRYPTION_PROVIDER"

// APIServerLabelSelector selects the kube-apiserver static pods on kubeadm,
// kind, minikube and Docker Desktop clusters.
const APIServerLabelSelector = "component=kube-apiserver"

// Encryption is the detection result.
type Encryption struct {
	State EncryptionState
	// Provider is the provider name (e.g. "kms", "aescbc") when known.
	Provider string
	// Source says how the result was obtained, for status messages.
	Source string
}

// String renders e.g. "Enabled (kms)" or "Unknown".
func (e Encryption) String() string {
	if e.Provider != "" && e.State == EncryptionEnabled {
		return fmt.Sprintf("%s (%s)", e.State, e.Provider)
	}
	return string(e.State)
}

// DetectEncryption decides the encryption-at-rest state.
//
// attestedProvider is the value of ProviderEnvVar; when set it wins, because
// it is the administrator's explicit statement. Otherwise apiServerPods (the
// pods matching APIServerLabelSelector in kube-system) are inspected for the
// --encryption-provider-config flag. That flag shows encryption is configured
// but not which provider, since the file it points at is on the node.
// With no attestation and no visible API server pods the state is Unknown:
// the operator never claims encryption it cannot see.
func DetectEncryption(attestedProvider string, apiServerPods []corev1.Pod) Encryption {
	if p := strings.ToLower(strings.TrimSpace(attestedProvider)); p != "" {
		if !knownProviders[p] {
			return Encryption{State: EncryptionUnknown,
				Source: fmt.Sprintf("%s=%q is not a known provider (aescbc, aesgcm, secretbox, kms, identity)", ProviderEnvVar, attestedProvider)}
		}
		if p == "identity" {
			return Encryption{State: EncryptionDisabled, Provider: p,
				Source: fmt.Sprintf("attested by %s", ProviderEnvVar)}
		}
		return Encryption{State: EncryptionEnabled, Provider: p,
			Source: fmt.Sprintf("attested by %s", ProviderEnvVar)}
	}

	if len(apiServerPods) == 0 {
		return Encryption{State: EncryptionUnknown,
			Source: fmt.Sprintf("the API server is not visible from the cluster (managed control plane?); set %s on the operator to state the provider", ProviderEnvVar)}
	}

	for _, pod := range apiServerPods {
		for _, c := range pod.Spec.Containers {
			for _, arg := range append(append([]string{}, c.Command...), c.Args...) {
				if strings.HasPrefix(arg, "--encryption-provider-config") {
					return Encryption{State: EncryptionEnabled,
						Source: fmt.Sprintf("kube-apiserver pod %s has --encryption-provider-config; the provider is not visible, set %s to confirm it", pod.Name, ProviderEnvVar)}
				}
			}
		}
	}
	return Encryption{State: EncryptionDisabled,
		Source: fmt.Sprintf("kube-apiserver pod %s runs without --encryption-provider-config, so Secrets are stored base64-encoded only", apiServerPods[0].Name)}
}

// Requirement is the protection a secret type asks for.
type Requirement int

const (
	RequireNone Requirement = iota
	RequireEncryption
	RequireKMS
)

// RequirementMet reports whether e satisfies r: true, false, or nil when it
// cannot be decided (for example encryption is on but the provider is unknown
// and KMS is required).
func RequirementMet(r Requirement, e Encryption) *bool {
	yes, no := true, false
	switch r {
	case RequireNone:
		return &yes
	case RequireEncryption:
		switch e.State {
		case EncryptionEnabled:
			return &yes
		case EncryptionDisabled:
			return &no
		}
		return nil
	case RequireKMS:
		switch {
		case e.State == EncryptionDisabled:
			return &no
		case e.State == EncryptionEnabled && e.Provider == "kms":
			return &yes
		case e.State == EncryptionEnabled && e.Provider != "":
			return &no
		}
		return nil
	}
	return nil
}
