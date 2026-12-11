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

// LegacyUserTypeLabel was used before spec.subjectKind existed.
const LegacyUserTypeLabel = "usertype"

// IsRbacType reports whether the secret type grants read access to a subject.
func IsRbacType(t string) bool {
	switch t {
	case SecretTypeBaseRbac, SecretTypeLocalEncryptedRbac, SecretTypeKmsEncryptedRbac:
		return true
	}
	return false
}

// EffectiveSubjectKind is spec.subjectKind, falling back to the legacy
// "usertype" label, then to ServiceAccount.
func (s *Sentinel) EffectiveSubjectKind() string {
	if s.Spec.SubjectKind != "" {
		return s.Spec.SubjectKind
	}
	if l := s.Labels[LegacyUserTypeLabel]; l != "" {
		return l
	}
	return SubjectKindServiceAccount
}
