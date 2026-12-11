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
	rbacv1 "k8s.io/api/rbac/v1"

	secopsv1alpha1 "github.com/kavinduxo/sentinel-operator/api/v1alpha1"
)

// IntentForSentinels builds the declared intent of the Sentinels governing a
// Secret: the subject granted access by Rbac* types plus spec.allowedReaders.
// Several Sentinels for one Secret are merged. trusted subjects (such as the
// operator itself) are treated as platform components.
func IntentForSentinels(sentinels []secopsv1alpha1.Sentinel, trusted ...Subject) *Intent {
	in := &Intent{Declared: true, Trusted: append([]Subject(nil), trusted...)}
	for i := range sentinels {
		s := &sentinels[i]
		if secopsv1alpha1.IsRbacType(s.Spec.SecretType) && s.Spec.ServiceAccount != "" {
			sub := Subject{Kind: s.EffectiveSubjectKind(), Name: s.Spec.ServiceAccount}
			if sub.Kind == rbacv1.ServiceAccountKind {
				sub.Namespace = s.Namespace
			}
			in.Intended = append(in.Intended, sub)
		}
		for _, a := range s.Spec.AllowedReaders {
			sub := Subject{Kind: a.Kind, Name: a.Name}
			if a.Kind == rbacv1.ServiceAccountKind {
				sub.Namespace = a.Namespace
				if sub.Namespace == "" {
					sub.Namespace = s.Namespace
				}
			}
			in.Allowed = append(in.Allowed, sub)
		}
	}
	return in
}
