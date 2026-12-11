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
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	secopsv1alpha1 "github.com/kavinduxo/sentinel-operator/api/v1alpha1"
	"github.com/kavinduxo/sentinel-operator/internal/access"
	"github.com/kavinduxo/sentinel-operator/internal/secaudit"
)

// legacyFinalizer was added by earlier versions. Cleanup is done through owner
// references, so it is removed when found.
const legacyFinalizer = "secops.kavinduxo.com/finalizer"

// secretNameIndex indexes Sentinels by spec.secretName so Secret events can be
// mapped to the Sentinels that govern them.
const secretNameIndex = ".spec.secretName"

// Condition types.
const (
	condReady            = "Ready"
	condSecretFound      = "SecretFound"
	condRBACReady        = "RBACReady"
	condEncryptionAtRest = "EncryptionAtRest"
)

const (
	requeueWaiting = 30 * time.Second // waiting for a Secret or ServiceAccount to appear
	requeueAudit   = 10 * time.Minute // periodic re-audit
	encryptionTTL  = time.Minute      // how long an encryption detection is reused
)

// SentinelReconciler reconciles a Sentinel object
type SentinelReconciler struct {
	client.Client
	Scheme *runtime.Scheme
	// APIReader reads without the cache. Used for pods, so the operator does
	// not hold every pod in the cluster in memory.
	APIReader client.Reader
	Recorder  record.EventRecorder
	// Now is replaceable in tests.
	Now func() time.Time
	// Operator is this operator's own ServiceAccount. It reads every Secret by
	// design, so the access analysis treats it as a platform component.
	Operator *access.Subject

	encMu      sync.Mutex
	encCached  secaudit.Encryption
	encFetched time.Time
}

//+kubebuilder:rbac:groups=secops.kavinduxo.com,resources=sentinels,verbs=get;list;watch;create;update;patch;delete
//+kubebuilder:rbac:groups=secops.kavinduxo.com,resources=sentinels/status,verbs=get;update;patch
//+kubebuilder:rbac:groups=secops.kavinduxo.com,resources=sentinels/finalizers,verbs=update
//+kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch
//+kubebuilder:rbac:groups="",resources=serviceaccounts,verbs=get;list;watch
//+kubebuilder:rbac:groups="",resources=pods,verbs=get;list
//+kubebuilder:rbac:groups="",resources=events,verbs=create;patch
//+kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=roles;rolebindings,verbs=get;list;watch;create;update;patch;delete
//+kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=clusterroles;clusterrolebindings,verbs=get;list;watch

// Reconcile brings the RBAC for a Sentinel's Secret to the desired state and
// records the Secret's protection status and audit findings.
func (r *SentinelReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	sentinel := &secopsv1alpha1.Sentinel{}
	if err := r.Get(ctx, req.NamespacedName, sentinel); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !sentinel.DeletionTimestamp.IsZero() {
		// Owned Roles and RoleBindings are garbage-collected through owner references.
		return ctrl.Result{}, r.removeLegacyFinalizer(ctx, sentinel)
	}
	if err := r.removeLegacyFinalizer(ctx, sentinel); err != nil {
		return ctrl.Result{}, err
	}

	status := sentinel.Status.DeepCopy()
	status.ObservedGeneration = sentinel.Generation
	gen := sentinel.Generation
	setCond := func(t string, s metav1.ConditionStatus, reason, msg string) {
		meta.SetStatusCondition(&status.Conditions, metav1.Condition{
			Type: t, Status: s, Reason: reason, Message: msg, ObservedGeneration: gen})
	}

	result := ctrl.Result{RequeueAfter: requeueAudit}
	waitFor := func() { result.RequeueAfter = requeueWaiting }
	var reconcileErr error

	// 1. The governed Secret.
	secret := &corev1.Secret{}
	secretErr := r.Get(ctx, types.NamespacedName{Namespace: sentinel.Namespace, Name: sentinel.Spec.SecretName}, secret)
	switch {
	case apierrors.IsNotFound(secretErr):
		secret = nil
		setCond(condSecretFound, metav1.ConditionFalse, "NotFound",
			fmt.Sprintf("Secret %q does not exist in namespace %q yet", sentinel.Spec.SecretName, sentinel.Namespace))
		waitFor()
	case secretErr != nil:
		return ctrl.Result{}, secretErr
	default:
		setCond(condSecretFound, metav1.ConditionTrue, "Found", fmt.Sprintf("Secret %q found", secret.Name))
	}

	// 2. Least-privilege read access.
	if isRbacType(sentinel.Spec.SecretType) {
		reason, msg, wait, err := r.reconcileRBAC(ctx, sentinel)
		switch {
		case err != nil:
			setCond(condRBACReady, metav1.ConditionFalse, reason, msg)
			reconcileErr = err
		case wait:
			setCond(condRBACReady, metav1.ConditionFalse, reason, msg)
			waitFor()
		default:
			setCond(condRBACReady, metav1.ConditionTrue, reason, msg)
		}
	} else {
		meta.RemoveStatusCondition(&status.Conditions, condRBACReady)
	}
	// Remove Roles/RoleBindings this Sentinel no longer wants (renamed, or type changed).
	if err := r.pruneOwnedRBAC(ctx, sentinel); err != nil {
		reconcileErr = errors.Join(reconcileErr, err)
	}

	// 3. Encryption at rest against what the type requires.
	enc := r.detectEncryption(ctx)
	status.EncryptionAtRest = enc.String()
	if req := encryptionRequirement(sentinel.Spec.SecretType); req != secaudit.RequireNone {
		need := "encryption at rest"
		if req == secaudit.RequireKMS {
			need = "encryption at rest with a KMS provider"
		}
		switch met := secaudit.RequirementMet(req, enc); {
		case met == nil:
			setCond(condEncryptionAtRest, metav1.ConditionUnknown, "CannotVerify",
				fmt.Sprintf("%s requires %s, which cannot be verified: %s", sentinel.Spec.SecretType, need, enc.Source))
		case *met:
			setCond(condEncryptionAtRest, metav1.ConditionTrue, "Satisfied",
				fmt.Sprintf("%s requires %s: %s (%s)", sentinel.Spec.SecretType, need, enc, enc.Source))
		default:
			setCond(condEncryptionAtRest, metav1.ConditionFalse, "NotSatisfied",
				fmt.Sprintf("%s requires %s, but it is %s: %s", sentinel.Spec.SecretType, need, enc, enc.Source))
		}
	} else {
		meta.RemoveStatusCondition(&status.Conditions, condEncryptionAtRest)
	}

	// 4. Audit.
	if secret != nil {
		pods := &corev1.PodList{}
		if err := r.reader().List(ctx, pods, client.InNamespace(sentinel.Namespace)); err != nil {
			logger.Error(err, "listing pods for audit")
		}
		now := r.now()
		in := secaudit.Input{Secret: secret, Pods: pods.Items, Encryption: enc, Now: now}
		if snap, err := r.accessSnapshot(ctx, pods.Items); err != nil {
			logger.Error(err, "reading RBAC for access analysis")
			status.Access = nil
		} else {
			rep := access.Evaluate(snap, access.Target{Namespace: sentinel.Namespace, Name: secret.Name}, r.intent(sentinel))
			in.Access = &rep
			status.Access = accessSummary(rep)
		}
		findings := secaudit.Audit(in)
		status.Findings = make([]secopsv1alpha1.Finding, 0, len(findings))
		for _, f := range findings {
			status.Findings = append(status.Findings, secopsv1alpha1.Finding{Type: f.Type, Severity: f.Severity, Message: f.Message})
		}
		t := metav1.NewTime(now)
		status.LastAuditTime = &t
	} else {
		status.Findings = nil
		status.Access = nil
	}

	// 5. Overall readiness.
	ready, notReady := true, ""
	for _, t := range []string{condSecretFound, condRBACReady, condEncryptionAtRest} {
		if c := meta.FindStatusCondition(status.Conditions, t); c != nil && c.Status != metav1.ConditionTrue {
			ready, notReady = false, fmt.Sprintf("%s is %s: %s", t, c.Status, c.Message)
			break
		}
	}
	if ready {
		setCond(condReady, metav1.ConditionTrue, "Reconciled",
			fmt.Sprintf("Secret %q is protected as %s", sentinel.Spec.SecretName, sentinel.Spec.SecretType))
	} else {
		setCond(condReady, metav1.ConditionFalse, "NotReady", notReady)
	}

	sentinel.Status = *status
	if err := r.Status().Update(ctx, sentinel); err != nil {
		if apierrors.IsConflict(err) {
			return ctrl.Result{Requeue: true}, nil
		}
		return ctrl.Result{}, errors.Join(reconcileErr, err)
	}
	if reconcileErr != nil {
		return ctrl.Result{}, reconcileErr
	}
	return result, nil
}

// reconcileRBAC creates or repairs the Role and RoleBinding that grant one
// subject `get` on exactly the governed Secret. It returns a condition reason
// and message; wait is true when a prerequisite is missing.
func (r *SentinelReconciler) reconcileRBAC(ctx context.Context, s *secopsv1alpha1.Sentinel) (reason, msg string, wait bool, err error) {
	kind := subjectKind(s)
	if kind != secopsv1alpha1.SubjectKindServiceAccount && kind != secopsv1alpha1.SubjectKindUser {
		return "InvalidSubjectKind", fmt.Sprintf("subject kind %q must be ServiceAccount or User", kind), false,
			fmt.Errorf("invalid subject kind %q", kind)
	}
	subjectName := s.Spec.ServiceAccount
	if subjectName == "" {
		return "SubjectMissing", "spec.serviceAccount must name the subject to grant read access to", false,
			errors.New("spec.serviceAccount is required for Rbac secret types")
	}
	if kind == secopsv1alpha1.SubjectKindServiceAccount {
		sa := &corev1.ServiceAccount{}
		if e := r.Get(ctx, types.NamespacedName{Namespace: s.Namespace, Name: subjectName}, sa); apierrors.IsNotFound(e) {
			return "ServiceAccountNotFound", fmt.Sprintf("ServiceAccount %q does not exist in namespace %q yet; access is not granted until it does", subjectName, s.Namespace), true, nil
		} else if e != nil {
			return "Error", e.Error(), false, e
		}
	}

	roleName, bindingName := roleNames(s)

	role := &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: roleName, Namespace: s.Namespace}}
	if e := r.checkOwnership(ctx, s, role); e != nil {
		return "Conflict", e.Error(), false, e
	}
	if _, e := controllerutil.CreateOrUpdate(ctx, r.Client, role, func() error {
		role.Labels = mergeLabels(role.Labels, managedLabels(s))
		role.Rules = desiredRules(s.Spec.SecretName)
		return controllerutil.SetControllerReference(s, role, r.Scheme)
	}); e != nil {
		return "Error", e.Error(), false, e
	}

	subject := desiredSubject(kind, subjectName, s.Namespace)
	roleRef := rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: roleName}

	binding := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: bindingName, Namespace: s.Namespace}}
	if e := r.checkOwnership(ctx, s, binding); e != nil {
		return "Conflict", e.Error(), false, e
	}
	// roleRef is immutable: replace the binding if it points elsewhere.
	existing := &rbacv1.RoleBinding{}
	if e := r.Get(ctx, client.ObjectKeyFromObject(binding), existing); e == nil && existing.RoleRef != roleRef {
		if e := r.Delete(ctx, existing); e != nil && !apierrors.IsNotFound(e) {
			return "Error", e.Error(), false, e
		}
	}
	if _, e := controllerutil.CreateOrUpdate(ctx, r.Client, binding, func() error {
		binding.Labels = mergeLabels(binding.Labels, managedLabels(s))
		binding.Subjects = []rbacv1.Subject{subject}
		if binding.CreationTimestamp.IsZero() {
			binding.RoleRef = roleRef
		}
		return controllerutil.SetControllerReference(s, binding, r.Scheme)
	}); e != nil {
		return "Error", e.Error(), false, e
	}

	return "Granted", fmt.Sprintf("%s %q may get only Secret %q (Role %q, RoleBinding %q)",
		kind, subjectName, s.Spec.SecretName, roleName, bindingName), false, nil
}

// checkOwnership refuses to take over a Role or RoleBinding someone else made.
func (r *SentinelReconciler) checkOwnership(ctx context.Context, s *secopsv1alpha1.Sentinel, obj client.Object) error {
	if err := r.Get(ctx, client.ObjectKeyFromObject(obj), obj); err != nil {
		return client.IgnoreNotFound(err)
	}
	if metav1.IsControlledBy(obj, s) {
		return nil
	}
	return fmt.Errorf("%T %q already exists and is not managed by this Sentinel; choose another name or delete it",
		obj, obj.GetName())
}

// pruneOwnedRBAC deletes Roles and RoleBindings controlled by the Sentinel that
// it no longer wants.
func (r *SentinelReconciler) pruneOwnedRBAC(ctx context.Context, s *secopsv1alpha1.Sentinel) error {
	wantRole, wantBinding := "", ""
	if isRbacType(s.Spec.SecretType) {
		wantRole, wantBinding = roleNames(s)
	}
	sel := client.MatchingLabelsSelector{Selector: labels.SelectorFromSet(managedLabels(s))}

	var errs error
	roles := &rbacv1.RoleList{}
	if err := r.List(ctx, roles, client.InNamespace(s.Namespace), sel); err != nil {
		return err
	}
	for i := range roles.Items {
		o := &roles.Items[i]
		if o.Name != wantRole && metav1.IsControlledBy(o, s) {
			errs = errors.Join(errs, client.IgnoreNotFound(r.Delete(ctx, o)))
		}
	}
	bindings := &rbacv1.RoleBindingList{}
	if err := r.List(ctx, bindings, client.InNamespace(s.Namespace), sel); err != nil {
		return errors.Join(errs, err)
	}
	for i := range bindings.Items {
		o := &bindings.Items[i]
		if o.Name != wantBinding && metav1.IsControlledBy(o, s) {
			errs = errors.Join(errs, client.IgnoreNotFound(r.Delete(ctx, o)))
		}
	}
	return errs
}

// detectEncryption returns the cluster's encryption-at-rest state, reusing a
// recent result because it is cluster-wide.
func (r *SentinelReconciler) detectEncryption(ctx context.Context) secaudit.Encryption {
	r.encMu.Lock()
	defer r.encMu.Unlock()
	if !r.encFetched.IsZero() && r.now().Sub(r.encFetched) < encryptionTTL {
		return r.encCached
	}
	var pods []corev1.Pod
	attested := os.Getenv(secaudit.ProviderEnvVar)
	if attested == "" {
		list := &corev1.PodList{}
		sel, _ := labels.Parse(secaudit.APIServerLabelSelector)
		if err := r.reader().List(ctx, list, client.InNamespace("kube-system"), client.MatchingLabelsSelector{Selector: sel}); err != nil {
			log.FromContext(ctx).Error(err, "listing kube-apiserver pods")
		} else {
			pods = list.Items
		}
	}
	r.encCached = secaudit.DetectEncryption(attested, pods)
	r.encFetched = r.now()
	return r.encCached
}

func (r *SentinelReconciler) removeLegacyFinalizer(ctx context.Context, s *secopsv1alpha1.Sentinel) error {
	if !controllerutil.ContainsFinalizer(s, legacyFinalizer) {
		return nil
	}
	controllerutil.RemoveFinalizer(s, legacyFinalizer)
	return client.IgnoreNotFound(r.Update(ctx, s))
}

func (r *SentinelReconciler) reader() client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return r.Client
}

func (r *SentinelReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func isRbacType(t string) bool { return secopsv1alpha1.IsRbacType(t) }

func encryptionRequirement(t string) secaudit.Requirement {
	switch t {
	case secopsv1alpha1.SecretTypeLocalEncrypted, secopsv1alpha1.SecretTypeLocalEncryptedRbac:
		return secaudit.RequireEncryption
	case secopsv1alpha1.SecretTypeKmsEncrypted, secopsv1alpha1.SecretTypeKmsEncryptedRbac:
		return secaudit.RequireKMS
	}
	return secaudit.RequireNone
}

func subjectKind(s *secopsv1alpha1.Sentinel) string { return s.EffectiveSubjectKind() }

func roleNames(s *secopsv1alpha1.Sentinel) (role, binding string) {
	role, binding = s.Spec.Role, s.Spec.RoleBinding
	if role == "" {
		role = s.Name + "-secret-reader"
	}
	if binding == "" {
		binding = s.Name + "-secret-reader"
	}
	return role, binding
}

// desiredRules grants get on exactly one Secret. list and watch are left out
// on purpose: resourceNames does not restrict list, so granting it would expose
// every Secret in the namespace.
func desiredRules(secretName string) []rbacv1.PolicyRule {
	return []rbacv1.PolicyRule{{
		APIGroups:     []string{""},
		Resources:     []string{"secrets"},
		ResourceNames: []string{secretName},
		Verbs:         []string{"get"},
	}}
}

func desiredSubject(kind, name, namespace string) rbacv1.Subject {
	if kind == secopsv1alpha1.SubjectKindUser {
		return rbacv1.Subject{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: name}
	}
	return rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Name: name, Namespace: namespace}
}

// managedLabels marks objects the operator created. Which Sentinel owns an
// object is decided by its controller owner reference, not a label, because a
// Sentinel name can be longer than a label value may be.
func managedLabels(_ *secopsv1alpha1.Sentinel) map[string]string {
	return map[string]string{"app.kubernetes.io/managed-by": "sentinel-operator"}
}

func mergeLabels(dst, src map[string]string) map[string]string {
	if dst == nil {
		dst = map[string]string{}
	}
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

// SetupWithManager sets up the controller with the Manager.
func (r *SentinelReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &secopsv1alpha1.Sentinel{}, secretNameIndex,
		func(o client.Object) []string {
			return []string{o.(*secopsv1alpha1.Sentinel).Spec.SecretName}
		}); err != nil {
		return err
	}
	return ctrl.NewControllerManagedBy(mgr).
		For(&secopsv1alpha1.Sentinel{}).
		// Any RBAC change can change who reads a Secret: namespaced objects
		// re-check the Sentinels in their namespace (owned ones included),
		// cluster-wide objects re-check every Sentinel.
		Watches(&rbacv1.Role{}, handler.EnqueueRequestsFromMapFunc(r.sentinelsInNamespace)).
		Watches(&rbacv1.RoleBinding{}, handler.EnqueueRequestsFromMapFunc(r.sentinelsInNamespace)).
		Watches(&rbacv1.ClusterRole{}, handler.EnqueueRequestsFromMapFunc(r.allSentinels)).
		Watches(&rbacv1.ClusterRoleBinding{}, handler.EnqueueRequestsFromMapFunc(r.allSentinels)).
		Watches(&corev1.Secret{}, handler.EnqueueRequestsFromMapFunc(r.sentinelsForSecret)).
		Complete(r)
}

// sentinelsForSecret maps a Secret event to the Sentinels governing it.
func (r *SentinelReconciler) sentinelsForSecret(ctx context.Context, obj client.Object) []reconcile.Request {
	list := &secopsv1alpha1.SentinelList{}
	if err := r.List(ctx, list, client.InNamespace(obj.GetNamespace()), client.MatchingFields{secretNameIndex: obj.GetName()}); err != nil {
		log.FromContext(ctx).Error(err, "mapping Secret to Sentinels", "secret", obj.GetName())
		return nil
	}
	reqs := make([]reconcile.Request, 0, len(list.Items))
	for _, s := range list.Items {
		reqs = append(reqs, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&s)})
	}
	return reqs
}

func (r *SentinelReconciler) sentinelsInNamespace(ctx context.Context, obj client.Object) []reconcile.Request {
	return r.sentinelRequests(ctx, client.InNamespace(obj.GetNamespace()))
}

func (r *SentinelReconciler) allSentinels(ctx context.Context, _ client.Object) []reconcile.Request {
	return r.sentinelRequests(ctx)
}

func (r *SentinelReconciler) sentinelRequests(ctx context.Context, opts ...client.ListOption) []reconcile.Request {
	list := &secopsv1alpha1.SentinelList{}
	if err := r.List(ctx, list, opts...); err != nil {
		log.FromContext(ctx).Error(err, "listing Sentinels")
		return nil
	}
	reqs := make([]reconcile.Request, 0, len(list.Items))
	for i := range list.Items {
		reqs = append(reqs, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])})
	}
	return reqs
}

// accessSnapshot collects the cluster-wide RBAC objects the access analysis needs.
func (r *SentinelReconciler) accessSnapshot(ctx context.Context, pods []corev1.Pod) (access.Snapshot, error) {
	snap := access.Snapshot{Pods: pods}
	roles := &rbacv1.RoleList{}
	if err := r.List(ctx, roles); err != nil {
		return snap, err
	}
	clusterRoles := &rbacv1.ClusterRoleList{}
	if err := r.List(ctx, clusterRoles); err != nil {
		return snap, err
	}
	bindings := &rbacv1.RoleBindingList{}
	if err := r.List(ctx, bindings); err != nil {
		return snap, err
	}
	clusterBindings := &rbacv1.ClusterRoleBindingList{}
	if err := r.List(ctx, clusterBindings); err != nil {
		return snap, err
	}
	snap.Roles, snap.ClusterRoles = roles.Items, clusterRoles.Items
	snap.RoleBindings, snap.ClusterRoleBindings = bindings.Items, clusterBindings.Items
	return snap, nil
}

// intent is who the Sentinel expects to read its Secret.
func (r *SentinelReconciler) intent(s *secopsv1alpha1.Sentinel) *access.Intent {
	var trusted []access.Subject
	if r.Operator != nil {
		trusted = append(trusted, *r.Operator)
	}
	return access.IntentForSentinels([]secopsv1alpha1.Sentinel{*s}, trusted...)
}

const (
	maxUnexpectedInStatus = 20
	maxPathsPerReader     = 5
)

// accessSummary condenses a report for the Sentinel's status.
func accessSummary(rep access.Report) *secopsv1alpha1.AccessSummary {
	sum := &secopsv1alpha1.AccessSummary{
		Readers:      len(rep.Readers),
		Intended:     rep.Counts[access.ClassIntended],
		Allowed:      rep.Counts[access.ClassAllowed],
		Platform:     rep.Counts[access.ClassPlatform],
		ClusterAdmin: rep.Counts[access.ClassClusterAdmin],
		Unexpected:   rep.Counts[access.ClassUnexpected] + rep.Counts[access.ClassUnreviewed],
	}
	unexpected := rep.Unexpected()
	// Direct readers first; Unexpected() keeps subject order within each group.
	ordered := make([]access.ClassifiedReader, 0, len(unexpected))
	for _, direct := range []bool{true, false} {
		for _, u := range unexpected {
			if u.Direct() == direct {
				ordered = append(ordered, u)
			}
		}
	}
	for i, u := range ordered {
		if i == maxUnexpectedInStatus {
			break
		}
		ar := secopsv1alpha1.AccessReader{Kind: u.Subject.Kind, Name: u.Subject.Name, Namespace: u.Subject.Namespace, Direct: u.Direct()}
		for j, p := range u.Paths {
			if j == maxPathsPerReader {
				ar.Paths = append(ar.Paths, fmt.Sprintf("and %d more", len(u.Paths)-maxPathsPerReader))
				break
			}
			ar.Paths = append(ar.Paths, p.String())
		}
		sum.UnexpectedReaders = append(sum.UnexpectedReaders, ar)
	}
	return sum
}
