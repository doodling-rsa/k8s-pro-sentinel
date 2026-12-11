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
	"sort"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
)

// request is one API action, in the terms RBAC authorizes.
type request struct {
	verb        string
	group       string
	resource    string
	subresource string
	// name is the object name; empty means "any object" (e.g. create, or list without a name).
	name string
}

// ruleAllows mirrors the RBAC authorizer's matching (k8s.io/kubernetes
// plugin/pkg/auth/authorizer/rbac): "*" wildcards for verbs, groups and
// resources, "*/sub" for subresources, and resourceNames limiting by name.
func ruleAllows(rule rbacv1.PolicyRule, r request) bool {
	if len(rule.NonResourceURLs) > 0 && len(rule.Resources) == 0 {
		return false
	}
	return verbMatches(rule, r.verb) &&
		groupMatches(rule, r.group) &&
		resourceMatches(rule, r.resource, r.subresource) &&
		nameMatches(rule, r.name)
}

func verbMatches(rule rbacv1.PolicyRule, verb string) bool {
	for _, v := range rule.Verbs {
		if v == rbacv1.VerbAll || v == verb {
			return true
		}
	}
	return false
}

func groupMatches(rule rbacv1.PolicyRule, group string) bool {
	for _, g := range rule.APIGroups {
		if g == rbacv1.APIGroupAll || g == group {
			return true
		}
	}
	return false
}

func resourceMatches(rule rbacv1.PolicyRule, resource, subresource string) bool {
	combined := resource
	if subresource != "" {
		combined = resource + "/" + subresource
	}
	for _, res := range rule.Resources {
		switch {
		case res == rbacv1.ResourceAll:
			return true
		case res == combined:
			return true
		case subresource != "" && res == "*/"+subresource:
			return true
		}
	}
	return false
}

// nameMatches: a rule without resourceNames covers every object. A rule with
// resourceNames covers a request only when the request names one of them;
// requests without a name (create, list of everything) are not covered.
func nameMatches(rule rbacv1.PolicyRule, name string) bool {
	if len(rule.ResourceNames) == 0 {
		return true
	}
	if name == "" {
		return false
	}
	for _, n := range rule.ResourceNames {
		if n == name {
			return true
		}
	}
	return false
}

// allowedVerbs returns which of verbs the rules allow for the request shape.
func allowedVerbs(rules []rbacv1.PolicyRule, verbs []string, r request) []string {
	var out []string
	for _, v := range verbs {
		r.verb = v
		for _, rule := range rules {
			if ruleAllows(rule, r) {
				out = append(out, v)
				break
			}
		}
	}
	return out
}

// allows reports whether any rule allows r.
func allows(rules []rbacv1.PolicyRule, r request) bool {
	for _, rule := range rules {
		if ruleAllows(rule, r) {
			return true
		}
	}
	return false
}

// namesAllowed reports which object names the rules allow r for: all=true when
// some rule has no resourceNames, otherwise the union of resourceNames.
func namesAllowed(rules []rbacv1.PolicyRule, r request) (all bool, names []string) {
	set := map[string]bool{}
	for _, rule := range rules {
		probe := r
		probe.name = ""
		if len(rule.ResourceNames) == 0 {
			if ruleAllows(rule, probe) {
				return true, nil
			}
			continue
		}
		for _, n := range rule.ResourceNames {
			probe.name = n
			if ruleAllows(rule, probe) {
				set[n] = true
			}
		}
	}
	for n := range set {
		names = append(names, n)
	}
	sort.Strings(names)
	return false, names
}

func isSystemName(name string) bool { return strings.HasPrefix(name, "system:") }
