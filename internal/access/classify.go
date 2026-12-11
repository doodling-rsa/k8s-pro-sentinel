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

	rbacv1 "k8s.io/api/rbac/v1"
)

// Class says whether a reader is expected.
type Class string

const (
	// ClassIntended: the subject the Secret is meant for.
	ClassIntended Class = "Intended"
	// ClassAllowed: listed as an additional expected reader.
	ClassAllowed Class = "Allowed"
	// ClassPlatform: Kubernetes components, kube-system ServiceAccounts and trusted operators.
	ClassPlatform Class = "Platform"
	// ClassClusterAdmin: access only through the cluster-admin ClusterRole bound cluster-wide.
	ClassClusterAdmin Class = "ClusterAdmin"
	// ClassUnexpected: none of the above, when the intended readers are known.
	ClassUnexpected Class = "Unexpected"
	// ClassUnreviewed: not a platform subject, and no intended readers were declared.
	ClassUnreviewed Class = "Unreviewed"
)

// ClusterAdminRole is the built-in superuser ClusterRole.
const ClusterAdminRole = "cluster-admin"

// Intent is who is expected to read the Secret. A nil *Intent means nothing is known.
type Intent struct {
	Intended []Subject
	Allowed  []Subject
	// Trusted subjects are treated as platform components (e.g. this operator).
	Trusted []Subject
	// Declared means Intended and Allowed are the complete list of expected
	// readers, so any other non-platform reader is Unexpected. Without it such
	// readers are Unreviewed.
	Declared bool
}

// broadGroups grant access to large populations and are never platform subjects.
var broadGroups = map[string]bool{
	"system:authenticated":   true,
	"system:unauthenticated": true,
	"system:serviceaccounts": true,
}

// IsPlatform reports whether a subject is part of Kubernetes itself:
// system: users and groups (except the broad groups that cover ordinary
// identities) and ServiceAccounts in kube-system.
func IsPlatform(s Subject) bool {
	switch s.Kind {
	case rbacv1.ServiceAccountKind:
		return s.Namespace == "kube-system"
	case rbacv1.GroupKind:
		if broadGroups[s.Name] || strings.HasPrefix(s.Name, "system:serviceaccounts:") {
			return false
		}
		return isSystemName(s.Name)
	case rbacv1.UserKind:
		return isSystemName(s.Name) && !strings.HasPrefix(s.Name, "system:serviceaccount:")
	}
	return false
}

// IsBroadGroup reports whether a subject is a group covering many identities,
// such as every authenticated user or every ServiceAccount in a namespace.
func IsBroadGroup(s Subject) bool {
	return s.Kind == rbacv1.GroupKind && (broadGroups[s.Name] || strings.HasPrefix(s.Name, "system:serviceaccounts:"))
}

// Classify decides whether a reader is expected.
func Classify(r Reader, intent *Intent) Class {
	if intent != nil {
		if contains(intent.Intended, r.Subject) {
			return ClassIntended
		}
		if contains(intent.Allowed, r.Subject) {
			return ClassAllowed
		}
		if contains(intent.Trusted, r.Subject) {
			return ClassPlatform
		}
	}
	if IsPlatform(r.Subject) {
		return ClassPlatform
	}
	if onlyClusterAdmin(r) {
		return ClassClusterAdmin
	}
	if intent == nil || !intent.Declared {
		return ClassUnreviewed
	}
	return ClassUnexpected
}

func onlyClusterAdmin(r Reader) bool {
	if len(r.Paths) == 0 {
		return false
	}
	for _, p := range r.Paths {
		if !p.Grant.ClusterWide || p.Grant.Role != "ClusterRole "+ClusterAdminRole {
			return false
		}
	}
	return true
}

func contains(list []Subject, s Subject) bool {
	for _, x := range list {
		if x.Kind == s.Kind && x.Name == s.Name && (x.Kind != rbacv1.ServiceAccountKind || x.Namespace == s.Namespace) {
			return true
		}
	}
	return false
}

// ClassifiedReader is a reader with its class.
type ClassifiedReader struct {
	Reader
	Class Class `json:"class"`
}

// Report is the classified result for one Secret.
type Report struct {
	Target  Target             `json:"target"`
	Readers []ClassifiedReader `json:"readers"`
	Counts  map[Class]int      `json:"counts"`
}

// Unexpected returns readers that are Unexpected (or Unreviewed when no intent was given).
func (r Report) Unexpected() []ClassifiedReader {
	var out []ClassifiedReader
	for _, c := range r.Readers {
		if c.Class == ClassUnexpected || c.Class == ClassUnreviewed {
			out = append(out, c)
		}
	}
	return out
}

// Evaluate analyzes and classifies the readers of a Secret.
func Evaluate(s Snapshot, t Target, intent *Intent) Report {
	rep := Report{Target: t, Counts: map[Class]int{}}
	for _, r := range Analyze(s, t) {
		c := Classify(r, intent)
		rep.Readers = append(rep.Readers, ClassifiedReader{Reader: r, Class: c})
		rep.Counts[c]++
	}
	return rep
}
