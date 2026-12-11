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

package controller

import (
	"context"
	"fmt"
	"os"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	secopsv1alpha1 "github.com/kavinduxo/sentinel-operator/api/v1alpha1"
	"github.com/kavinduxo/sentinel-operator/internal/access"
	"github.com/kavinduxo/sentinel-operator/internal/secaudit"
)

var _ = Describe("Sentinel controller", func() {
	var (
		ctx context.Context
		ns  string
		r   *SentinelReconciler
	)

	newSentinel := func(name, secretName, secretType string, mutate ...func(*secopsv1alpha1.Sentinel)) *secopsv1alpha1.Sentinel {
		s := &secopsv1alpha1.Sentinel{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
			Spec:       secopsv1alpha1.SentinelSpec{SecretName: secretName, SecretType: secretType},
		}
		for _, m := range mutate {
			m(s)
		}
		return s
	}

	reconcileOnce := func(name string) (ctrl.Result, error) {
		return r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: name}})
	}

	get := func(name string) *secopsv1alpha1.Sentinel {
		s := &secopsv1alpha1.Sentinel{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: ns, Name: name}, s)).To(Succeed())
		return s
	}

	cond := func(s *secopsv1alpha1.Sentinel, t string) *metav1.Condition {
		return meta.FindStatusCondition(s.Status.Conditions, t)
	}

	createSecret := func(name string) {
		Expect(k8sClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
			StringData: map[string]string{"example-key": "example-value"},
		})).To(Succeed())
	}

	createSA := func(name string) {
		Expect(k8sClient.Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns}})).To(Succeed())
	}

	BeforeEach(func() {
		ctx = context.Background()
		n := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{GenerateName: "sentinel-test-"}}
		Expect(k8sClient.Create(ctx, n)).To(Succeed())
		ns = n.Name
		Expect(os.Unsetenv(secaudit.ProviderEnvVar)).To(Succeed())
		r = &SentinelReconciler{Client: k8sClient, APIReader: k8sClient, Scheme: scheme.Scheme}
	})

	Context("API validation", func() {
		It("rejects secret values in spec.data", func() {
			s := newSentinel("with-data", "x", secopsv1alpha1.SecretTypeBase, func(s *secopsv1alpha1.Sentinel) {
				s.Spec.Data = map[string]string{"example-key": "should-not-be-stored"}
			})
			err := k8sClient.Create(ctx, s)
			Expect(apierrors.IsInvalid(err)).To(BeTrue(), "got %v", err)
		})

		It("rejects an unknown secretType", func() {
			err := k8sClient.Create(ctx, newSentinel("bad-type", "x", "BaseSecret2"))
			Expect(apierrors.IsInvalid(err)).To(BeTrue(), "got %v", err)
		})
	})

	Context("BaseSecret", func() {
		It("waits for the Secret, then becomes Ready and audits it", func() {
			Expect(k8sClient.Create(ctx, newSentinel("base", "app-secret", secopsv1alpha1.SecretTypeBase))).To(Succeed())

			res, err := reconcileOnce("base")
			Expect(err).NotTo(HaveOccurred())
			Expect(res.RequeueAfter).To(Equal(requeueWaiting))
			s := get("base")
			Expect(cond(s, condSecretFound).Status).To(Equal(metav1.ConditionFalse))
			Expect(cond(s, condReady).Status).To(Equal(metav1.ConditionFalse))
			Expect(cond(s, condRBACReady)).To(BeNil())

			createSecret("app-secret")
			res, err = reconcileOnce("base")
			Expect(err).NotTo(HaveOccurred())
			Expect(res.RequeueAfter).To(Equal(requeueAudit))
			s = get("base")
			Expect(cond(s, condReady).Status).To(Equal(metav1.ConditionTrue))
			Expect(s.Status.ObservedGeneration).To(Equal(s.Generation))
			Expect(s.Status.LastAuditTime).NotTo(BeNil())
			// envtest has no kube-apiserver pod and nothing is attested.
			Expect(s.Status.EncryptionAtRest).To(Equal("Unknown"))
			Expect(s.Status.Findings).To(ContainElement(HaveField("Type", secaudit.FindingEncryptionUnknown)))
		})

		It("flags a Secret consumed through environment variables", func() {
			createSecret("env-secret")
			Expect(k8sClient.Create(ctx, &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "consumer", Namespace: ns},
				Spec: corev1.PodSpec{Containers: []corev1.Container{{
					Name: "app", Image: "busybox",
					EnvFrom: []corev1.EnvFromSource{{SecretRef: &corev1.SecretEnvSource{
						LocalObjectReference: corev1.LocalObjectReference{Name: "env-secret"}}}},
				}}},
			})).To(Succeed())
			Expect(k8sClient.Create(ctx, newSentinel("env", "env-secret", secopsv1alpha1.SecretTypeBase))).To(Succeed())

			_, err := reconcileOnce("env")
			Expect(err).NotTo(HaveOccurred())
			Expect(get("env").Status.Findings).To(ContainElement(SatisfyAll(
				HaveField("Type", secaudit.FindingExposedAsEnvVar),
				HaveField("Message", ContainSubstring("consumer")))))
		})
	})

	Context("RbacBaseSecret", func() {
		It("grants get on exactly the one Secret to the ServiceAccount", func() {
			createSecret("db")
			createSA("app")
			Expect(k8sClient.Create(ctx, newSentinel("db", "db", secopsv1alpha1.SecretTypeBaseRbac, func(s *secopsv1alpha1.Sentinel) {
				s.Spec.ServiceAccount = "app"
			}))).To(Succeed())

			_, err := reconcileOnce("db")
			Expect(err).NotTo(HaveOccurred())

			role := &rbacv1.Role{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: ns, Name: "db-secret-reader"}, role)).To(Succeed())
			Expect(role.Rules).To(Equal(desiredRules("db")))
			Expect(role.Rules[0].Verbs).To(Equal([]string{"get"}))
			Expect(role.Rules[0].ResourceNames).To(Equal([]string{"db"}))

			rb := &rbacv1.RoleBinding{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: ns, Name: "db-secret-reader"}, rb)).To(Succeed())
			Expect(rb.Subjects).To(Equal([]rbacv1.Subject{{Kind: "ServiceAccount", Name: "app", Namespace: ns}}))
			Expect(rb.RoleRef).To(Equal(rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "db-secret-reader"}))

			s := get("db")
			Expect(metav1.IsControlledBy(role, s)).To(BeTrue())
			Expect(metav1.IsControlledBy(rb, s)).To(BeTrue())
			Expect(cond(s, condRBACReady).Status).To(Equal(metav1.ConditionTrue))
			Expect(cond(s, condReady).Status).To(Equal(metav1.ConditionTrue))
		})

		It("repairs drift in the Role it manages", func() {
			createSecret("db")
			createSA("app")
			Expect(k8sClient.Create(ctx, newSentinel("drift", "db", secopsv1alpha1.SecretTypeBaseRbac, func(s *secopsv1alpha1.Sentinel) {
				s.Spec.ServiceAccount = "app"
			}))).To(Succeed())
			_, err := reconcileOnce("drift")
			Expect(err).NotTo(HaveOccurred())

			role := &rbacv1.Role{}
			key := types.NamespacedName{Namespace: ns, Name: "drift-secret-reader"}
			Expect(k8sClient.Get(ctx, key, role)).To(Succeed())
			role.Rules = []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get", "list", "watch"}}}
			Expect(k8sClient.Update(ctx, role)).To(Succeed())

			_, err = reconcileOnce("drift")
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, key, role)).To(Succeed())
			Expect(role.Rules).To(Equal(desiredRules("db")))
		})

		It("waits for a missing ServiceAccount without granting access", func() {
			createSecret("db")
			Expect(k8sClient.Create(ctx, newSentinel("nosa", "db", secopsv1alpha1.SecretTypeBaseRbac, func(s *secopsv1alpha1.Sentinel) {
				s.Spec.ServiceAccount = "later"
			}))).To(Succeed())

			res, err := reconcileOnce("nosa")
			Expect(err).NotTo(HaveOccurred())
			Expect(res.RequeueAfter).To(Equal(requeueWaiting))
			Expect(cond(get("nosa"), condRBACReady).Reason).To(Equal("ServiceAccountNotFound"))
			err = k8sClient.Get(ctx, types.NamespacedName{Namespace: ns, Name: "nosa-secret-reader"}, &rbacv1.RoleBinding{})
			Expect(apierrors.IsNotFound(err)).To(BeTrue())
		})

		It("binds a User with the RBAC API group", func() {
			createSecret("db")
			Expect(k8sClient.Create(ctx, newSentinel("user", "db", secopsv1alpha1.SecretTypeBaseRbac, func(s *secopsv1alpha1.Sentinel) {
				s.Spec.SubjectKind = secopsv1alpha1.SubjectKindUser
				s.Spec.ServiceAccount = "alice@example.com"
			}))).To(Succeed())
			_, err := reconcileOnce("user")
			Expect(err).NotTo(HaveOccurred())

			rb := &rbacv1.RoleBinding{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: ns, Name: "user-secret-reader"}, rb)).To(Succeed())
			Expect(rb.Subjects).To(Equal([]rbacv1.Subject{{Kind: "User", APIGroup: rbacv1.GroupName, Name: "alice@example.com"}}))
		})

		It("refuses to take over a Role it did not create", func() {
			createSecret("db")
			createSA("app")
			foreign := &rbacv1.Role{
				ObjectMeta: metav1.ObjectMeta{Name: "shared-role", Namespace: ns},
				Rules:      []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"configmaps"}, Verbs: []string{"get"}}},
			}
			Expect(k8sClient.Create(ctx, foreign)).To(Succeed())
			Expect(k8sClient.Create(ctx, newSentinel("takeover", "db", secopsv1alpha1.SecretTypeBaseRbac, func(s *secopsv1alpha1.Sentinel) {
				s.Spec.ServiceAccount = "app"
				s.Spec.Role = "shared-role"
			}))).To(Succeed())

			_, err := reconcileOnce("takeover")
			Expect(err).To(HaveOccurred())
			Expect(cond(get("takeover"), condRBACReady).Reason).To(Equal("Conflict"))
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(foreign), foreign)).To(Succeed())
			Expect(foreign.Rules[0].Resources).To(Equal([]string{"configmaps"}))
		})

		It("removes its RBAC when the type no longer needs it", func() {
			createSecret("db")
			createSA("app")
			Expect(k8sClient.Create(ctx, newSentinel("downgrade", "db", secopsv1alpha1.SecretTypeBaseRbac, func(s *secopsv1alpha1.Sentinel) {
				s.Spec.ServiceAccount = "app"
			}))).To(Succeed())
			_, err := reconcileOnce("downgrade")
			Expect(err).NotTo(HaveOccurred())

			s := get("downgrade")
			s.Spec.SecretType = secopsv1alpha1.SecretTypeBase
			Expect(k8sClient.Update(ctx, s)).To(Succeed())
			_, err = reconcileOnce("downgrade")
			Expect(err).NotTo(HaveOccurred())

			key := types.NamespacedName{Namespace: ns, Name: "downgrade-secret-reader"}
			Expect(apierrors.IsNotFound(k8sClient.Get(ctx, key, &rbacv1.Role{}))).To(BeTrue())
			Expect(apierrors.IsNotFound(k8sClient.Get(ctx, key, &rbacv1.RoleBinding{}))).To(BeTrue())
			Expect(cond(get("downgrade"), condRBACReady)).To(BeNil())
		})
	})

	Context("encryption at rest", func() {
		encCond := func(name, secretType string) *metav1.Condition {
			createSecret(name)
			Expect(k8sClient.Create(ctx, newSentinel(name, name, secretType))).To(Succeed())
			_, err := reconcileOnce(name)
			Expect(err).NotTo(HaveOccurred())
			return cond(get(name), condEncryptionAtRest)
		}

		It("is Unknown when it cannot be seen", func() {
			c := encCond("unknown", secopsv1alpha1.SecretTypeLocalEncrypted)
			Expect(c.Status).To(Equal(metav1.ConditionUnknown))
			Expect(cond(get("unknown"), condReady).Status).To(Equal(metav1.ConditionFalse))
		})

		It("is satisfied when a KMS provider is attested", func() {
			Expect(os.Setenv(secaudit.ProviderEnvVar, "kms")).To(Succeed())
			Expect(encCond("kms", secopsv1alpha1.SecretTypeKmsEncrypted).Status).To(Equal(metav1.ConditionTrue))
			Expect(get("kms").Status.EncryptionAtRest).To(Equal("Enabled (kms)"))
		})

		It("is not satisfied for a KMS type when the provider is aescbc", func() {
			Expect(os.Setenv(secaudit.ProviderEnvVar, "aescbc")).To(Succeed())
			Expect(encCond("aes", secopsv1alpha1.SecretTypeKmsEncrypted).Status).To(Equal(metav1.ConditionFalse))
		})

		It("reads the kube-apiserver pod when one is visible", func() {
			pod := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name: fmt.Sprintf("kube-apiserver-%d", time.Now().UnixNano()), Namespace: "kube-system",
					Labels: map[string]string{"component": "kube-apiserver"},
				},
				Spec: corev1.PodSpec{Containers: []corev1.Container{{
					Name: "kube-apiserver", Image: "registry.k8s.io/kube-apiserver:v1.27.1",
					Command: []string{"kube-apiserver", "--secure-port=6443"},
				}}},
			}
			Expect(k8sClient.Create(ctx, pod)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(context.Background(), pod) })

			c := encCond("nopod-flag", secopsv1alpha1.SecretTypeLocalEncrypted)
			Expect(c.Status).To(Equal(metav1.ConditionFalse))
			Expect(get("nopod-flag").Status.Findings).To(ContainElement(SatisfyAll(
				HaveField("Type", secaudit.FindingEncryptionDisabled),
				HaveField("Severity", secaudit.SeverityHigh))))
		})
	})

	Context("access analysis", func() {
		grantGet := func(name, subjectNS, subject string) {
			Expect(k8sClient.Create(ctx, &rbacv1.Role{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
				Rules:      []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}}},
			})).To(Succeed())
			Expect(k8sClient.Create(ctx, &rbacv1.RoleBinding{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
				Subjects:   []rbacv1.Subject{{Kind: "ServiceAccount", Name: subject, Namespace: subjectNS}},
				RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: name},
			})).To(Succeed())
		}

		It("reports unexpected readers until they are allowed", func() {
			createSecret("db")
			createSA("app")
			grantGet("snoop-reads-secrets", ns, "snoop")
			Expect(k8sClient.Create(ctx, newSentinel("guarded", "db", secopsv1alpha1.SecretTypeBaseRbac, func(s *secopsv1alpha1.Sentinel) {
				s.Spec.ServiceAccount = "app"
			}))).To(Succeed())

			_, err := reconcileOnce("guarded")
			Expect(err).NotTo(HaveOccurred())
			s := get("guarded")
			Expect(s.Status.Access).NotTo(BeNil())
			Expect(s.Status.Access.Intended).To(Equal(1))
			Expect(s.Status.Access.Unexpected).To(Equal(1))
			Expect(s.Status.Access.UnexpectedReaders).To(HaveLen(1))
			snoop := s.Status.Access.UnexpectedReaders[0]
			Expect(snoop.Name).To(Equal("snoop"))
			Expect(snoop.Direct).To(BeTrue())
			Expect(snoop.Paths[0]).To(ContainSubstring("RoleBinding " + ns + "/snoop-reads-secrets"))
			Expect(s.Status.Findings).To(ContainElement(SatisfyAll(
				HaveField("Type", secaudit.FindingExcessReaders),
				HaveField("Severity", secaudit.SeverityHigh),
				HaveField("Message", ContainSubstring("snoop")))))
			// envtest's bootstrap RBAC (system:masters, controllers in kube-system) is platform, not unexpected.
			Expect(s.Status.Access.Platform).To(BeNumerically(">", 0))

			s.Spec.AllowedReaders = []secopsv1alpha1.SubjectRef{{Kind: "ServiceAccount", Name: "snoop"}}
			Expect(k8sClient.Update(ctx, s)).To(Succeed())
			_, err = reconcileOnce("guarded")
			Expect(err).NotTo(HaveOccurred())
			s = get("guarded")
			Expect(s.Status.Access.Unexpected).To(Equal(0))
			Expect(s.Status.Access.Allowed).To(Equal(1))
			Expect(s.Status.Findings).NotTo(ContainElement(HaveField("Type", secaudit.FindingExcessReaders)))
		})

		It("treats the operator's own ServiceAccount as a platform component", func() {
			createSecret("plain")
			grantGet("operator-reads-secrets", ns, "sentinel-operator")
			Expect(k8sClient.Create(ctx, newSentinel("trusted", "plain", secopsv1alpha1.SecretTypeBase))).To(Succeed())

			_, err := reconcileOnce("trusted")
			Expect(err).NotTo(HaveOccurred())
			Expect(get("trusted").Status.Access.Unexpected).To(Equal(1))

			r.Operator = &access.Subject{Kind: "ServiceAccount", Namespace: ns, Name: "sentinel-operator"}
			_, err = reconcileOnce("trusted")
			Expect(err).NotTo(HaveOccurred())
			Expect(get("trusted").Status.Access.Unexpected).To(Equal(0))
		})
	})

	It("removes the legacy finalizer", func() {
		s := newSentinel("legacy", "x", secopsv1alpha1.SecretTypeBase)
		s.Finalizers = []string{legacyFinalizer}
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		_, err := reconcileOnce("legacy")
		Expect(err).NotTo(HaveOccurred())
		Expect(get("legacy").Finalizers).To(BeEmpty())
	})
})
