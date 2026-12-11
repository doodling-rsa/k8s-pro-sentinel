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

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Secret types understood by the operator.
const (
	SecretTypeBase               = "BaseSecret"
	SecretTypeBaseRbac           = "RbacBaseSecret"
	SecretTypeLocalEncrypted     = "SecuredSecret"
	SecretTypeLocalEncryptedRbac = "RbacSecuredSecret"
	SecretTypeKmsEncrypted       = "KMSSecuredSecret"
	SecretTypeKmsEncryptedRbac   = "RbacKMSSecuredSecret"
)

// Subject kinds that can be granted read access to the governed Secret.
const (
	SubjectKindServiceAccount = "ServiceAccount"
	SubjectKindUser           = "User"
)

// SentinelSpec defines the desired state of Sentinel.
//
// A Sentinel governs an existing Secret in its own namespace: it grants
// least-privilege read access to it, checks the cluster's encryption at rest
// against what the secret type requires, and audits how the Secret is stored
// and consumed. The Sentinel never carries the secret value itself.
type SentinelSpec struct {
	// SecretName is the name of the Secret, in the Sentinel's namespace, that this Sentinel governs.
	// Create the Secret with `kubectl create secret` before or after the Sentinel.
	// +kubebuilder:validation:MinLength=1
	// +operator-sdk:csv:customresourcedefinitions:type=spec,displayName="Secret Name"
	SecretName string `json:"secretName"`

	// Data is no longer supported and must be empty. Secret values placed in a custom resource
	// are stored in etcd without encryption at rest and are readable by anyone who can read
	// Sentinels. Store values in the Secret named by secretName instead.
	// +kubebuilder:validation:MaxProperties=0
	// +operator-sdk:csv:customresourcedefinitions:type=spec,displayName="Data (unsupported)"
	Data map[string]string `json:"data,omitempty"`

	// SecretType defines the protection level the Secret requires.
	// Rbac* types grant read access to exactly this Secret to one subject.
	// Secured* types require encryption at rest; KMS* types require a KMS provider.
	// +kubebuilder:validation:Enum=BaseSecret;RbacBaseSecret;SecuredSecret;RbacSecuredSecret;KMSSecuredSecret;RbacKMSSecuredSecret
	// +operator-sdk:csv:customresourcedefinitions:type=spec,displayName="Secret Type"
	SecretType string `json:"secretType"`

	// SubjectKind is the kind of subject granted read access for Rbac* types.
	// Defaults to ServiceAccount. Falls back to the legacy "usertype" label when unset.
	// +kubebuilder:validation:Enum=ServiceAccount;User
	// +optional
	// +operator-sdk:csv:customresourcedefinitions:type=spec,displayName="Subject Kind"
	SubjectKind string `json:"subjectKind,omitempty"`

	// ServiceAccount is the name of the subject (ServiceAccount or User) granted read access
	// for Rbac* types. Required for Rbac* types.
	// +optional
	// +operator-sdk:csv:customresourcedefinitions:type=spec,displayName="Subject Name"
	ServiceAccount string `json:"serviceAccount,omitempty"`

	// Role is the name of the Role the operator creates for Rbac* types.
	// Defaults to "<sentinel-name>-secret-reader".
	// +optional
	// +operator-sdk:csv:customresourcedefinitions:type=spec,displayName="Role"
	Role string `json:"role,omitempty"`

	// RoleBinding is the name of the RoleBinding the operator creates for Rbac* types.
	// Defaults to "<sentinel-name>-secret-reader".
	// +optional
	// +operator-sdk:csv:customresourcedefinitions:type=spec,displayName="Role Binding"
	RoleBinding string `json:"roleBinding,omitempty"`

	// AllowedReaders are subjects, besides the one granted access for Rbac* types, that are
	// expected to be able to read the Secret (for example a backup tool or a deploy pipeline).
	// Any other subject that can read it, directly or indirectly, is reported as an
	// ExcessReaders finding. Kubernetes system components and cluster-admin are never reported.
	// +optional
	// +operator-sdk:csv:customresourcedefinitions:type=spec,displayName="Allowed Readers"
	AllowedReaders []SubjectRef `json:"allowedReaders,omitempty"`
}

// SubjectRef identifies an RBAC subject.
type SubjectRef struct {
	// Kind is ServiceAccount, User or Group.
	// +kubebuilder:validation:Enum=ServiceAccount;User;Group
	Kind string `json:"kind"`
	// Name of the subject.
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`
	// Namespace of a ServiceAccount. Defaults to the Sentinel's namespace.
	// +optional
	Namespace string `json:"namespace,omitempty"`
}

// AccessReader is a subject that can read the governed Secret, and how.
type AccessReader struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
	// Direct is true when the subject can get, list or watch the Secret itself.
	Direct bool `json:"direct"`
	// Paths explain how the subject reaches the Secret (at most 5).
	Paths []string `json:"paths"`
}

// AccessSummary is the result of analyzing who can read the governed Secret.
type AccessSummary struct {
	// Readers is the number of subjects that can read the Secret, directly or indirectly.
	Readers int `json:"readers"`
	// Intended is the number of readers that are the Secret's intended subject.
	Intended int `json:"intended"`
	// Allowed is the number of readers listed in spec.allowedReaders.
	Allowed int `json:"allowed"`
	// Platform is the number of Kubernetes system components, kube-system ServiceAccounts and this operator.
	Platform int `json:"platform"`
	// ClusterAdmin is the number of subjects whose only access is the cluster-admin ClusterRole.
	ClusterAdmin int `json:"clusterAdmin"`
	// Unexpected is the number of other readers.
	Unexpected int `json:"unexpected"`
	// UnexpectedReaders lists unexpected readers, direct readers first (at most 20).
	// +optional
	UnexpectedReaders []AccessReader `json:"unexpectedReaders,omitempty"`
}

// Finding is one result of auditing the governed Secret.
type Finding struct {
	// Type is a stable CamelCase identifier, e.g. PlaintextInLastAppliedAnnotation.
	Type string `json:"type"`
	// Severity is one of High, Medium, Low, Info.
	Severity string `json:"severity"`
	// Message explains the finding and how to fix it.
	Message string `json:"message"`
}

// SentinelStatus defines the observed state of Sentinel
type SentinelStatus struct {
	// Conditions store the status conditions of the Sentinel.
	// Types: Ready, SecretFound, RBACReady, EncryptionAtRest.
	// +operator-sdk:csv:customresourcedefinitions:type=status,displayName="Conditions"
	Conditions []metav1.Condition `json:"conditions,omitempty" patchStrategy:"merge" patchMergeKey:"type" protobuf:"bytes,1,rep,name=conditions"`

	// ObservedGeneration is the spec generation the status reflects.
	// +operator-sdk:csv:customresourcedefinitions:type=status,displayName="Observed Generation"
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// EncryptionAtRest is the cluster's encryption-at-rest state as the operator could determine it:
	// Enabled, Disabled or Unknown, with the provider when known (e.g. "Enabled (kms)").
	// +operator-sdk:csv:customresourcedefinitions:type=status,displayName="Encryption At Rest"
	EncryptionAtRest string `json:"encryptionAtRest,omitempty"`

	// Findings are the results of the latest audit of the governed Secret.
	// +operator-sdk:csv:customresourcedefinitions:type=status,displayName="Findings"
	Findings []Finding `json:"findings,omitempty"`

	// Access summarizes who can read the governed Secret and flags unexpected readers.
	// +optional
	// +operator-sdk:csv:customresourcedefinitions:type=status,displayName="Access"
	Access *AccessSummary `json:"access,omitempty"`

	// LastAuditTime is when the Secret was last audited.
	// +operator-sdk:csv:customresourcedefinitions:type=status,displayName="Last Audit Time"
	LastAuditTime *metav1.Time `json:"lastAuditTime,omitempty"`
}

//+kubebuilder:object:root=true
//+kubebuilder:subresource:status
//+kubebuilder:printcolumn:name="Secret",type=string,JSONPath=`.spec.secretName`
//+kubebuilder:printcolumn:name="Type",type=string,JSONPath=`.spec.secretType`
//+kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
//+kubebuilder:printcolumn:name="Encryption",type=string,JSONPath=`.status.encryptionAtRest`
//+kubebuilder:printcolumn:name="Unexpected Readers",type=integer,JSONPath=`.status.access.unexpected`
//+kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// Sentinel is the Schema for the sentinels API
// +operator-sdk:csv:customresourcedefinitions:displayName="Sentinel",resources={{Secret,v1,governed-secret},{Role,v1,sentinel-secret-reader},{RoleBinding,v1,sentinel-secret-reader}}
type Sentinel struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   SentinelSpec   `json:"spec,omitempty"`
	Status SentinelStatus `json:"status,omitempty"`
}

//+kubebuilder:object:root=true

// SentinelList contains a list of Sentinel
type SentinelList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Sentinel `json:"items"`
}

func init() {
	SchemeBuilder.Register(&Sentinel{}, &SentinelList{})
}
