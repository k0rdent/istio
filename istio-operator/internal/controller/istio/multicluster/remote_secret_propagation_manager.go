package multicluster

import (
	"context"
	"encoding/json"
	"fmt"

	kcmv1beta1 "github.com/K0rdent/kcm/api/v1beta1"
	"github.com/k0rdent/istio/istio-operator/internal/controller/istio"
	"github.com/k0rdent/istio/istio-operator/internal/controller/istio/cert"
	remotesecret "github.com/k0rdent/istio/istio-operator/internal/controller/istio/remote-secret"
	"github.com/k0rdent/istio/istio-operator/internal/controller/record"
	"github.com/k0rdent/istio/istio-operator/internal/controller/utils"
	"github.com/k0rdent/istio/istio-operator/internal/hash"
	"github.com/k0rdent/istio/istio-operator/internal/labels"
	addoncontrollerv1beta1 "github.com/projectsveltos/addon-controller/api/v1beta1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

const (
	// SpecHashAnnotation stores a hash of the desired MultiClusterService spec and secret revisions,
	// so changes to mesh membership or CA material trigger an update.
	SpecHashAnnotation = "k0rdent.mirantis.com/istio-spec-hash"
	// RootBundleHashAnnotation records the public root bundle revision requested
	// by the shared propagation resource.
	RootBundleHashAnnotation = "k0rdent.mirantis.com/istio-root-bundle-hash"
	// CASecretHashAnnotation records the member's intermediate CA revision
	// requested by the propagation resource.
	CASecretHashAnnotation = "k0rdent.mirantis.com/istio-ca-secret-hash"
	// RootBundleSecretName is the management-cluster Secret propagated as public trust.
	RootBundleSecretName = istio.RootBundleSecretName
	// RootBundleMultiClusterServiceName is the shared owner of the public root bundle release.
	RootBundleMultiClusterServiceName = RootBundleSecretName

	// The legacy per-cluster services use KCM's default priority of 100.
	rootBundlePriority = 101
)

type RemoteSecretPropagationManager struct {
	// client reads source Secrets and reconciles MultiClusterService resources.
	client client.Client
}

func New(c client.Client) *RemoteSecretPropagationManager {
	return &RemoteSecretPropagationManager{
		client: c,
	}
}

func (m *RemoteSecretPropagationManager) TryCreate(ctx context.Context, clusterDeployment *kcmv1beta1.ClusterDeployment) error {
	log := log.FromContext(ctx)

	if !utils.IsInMesh(clusterDeployment) {
		m.sendMissingMeshLabelEvent(clusterDeployment)
	}

	if err := m.tryDeleteDeprecatedPropagationMCS(ctx, clusterDeployment.Name, clusterDeployment.Namespace); err != nil {
		log.Error(err, "Failed to delete deprecated MultiClusterService for secret propagation")
	}

	operation, err := m.createOrUpdateMultiClusterService(ctx, clusterDeployment)
	if err != nil {
		return err
	}

	switch operation {
	case controllerutil.OperationResultCreated:
		m.sendCreationEvent(clusterDeployment)
		log.Info("MultiClusterService successfully created")
	case controllerutil.OperationResultUpdated:
		m.sendUpdateEvent(clusterDeployment)
		log.Info("MultiClusterService successfully updated")
	}
	return nil
}

// createOrUpdateMultiClusterService applies the desired propagation resource
// while retaining its normalized payload and no-op behavior.
func (m *RemoteSecretPropagationManager) createOrUpdateMultiClusterService(
	ctx context.Context,
	cd *kcmv1beta1.ClusterDeployment,
) (controllerutil.OperationResult, error) {
	if err := m.waitForRootBundleHandoff(ctx, MultiClusterServiceName(cd.Name, cd.Namespace)); err != nil {
		return controllerutil.OperationResultNone, err
	}
	desiredMCS, err := m.desiredMultiClusterService(ctx, cd)
	if err != nil {
		return controllerutil.OperationResultNone, fmt.Errorf("failed to build desired MultiClusterService: %w", err)
	}
	return m.reconcileMultiClusterService(ctx, desiredMCS)
}

func (m *RemoteSecretPropagationManager) reconcileMultiClusterService(
	ctx context.Context,
	desiredMCS *kcmv1beta1.MultiClusterService,
) (controllerutil.OperationResult, error) {
	specData, err := json.Marshal(desiredMCS.Spec)
	if err != nil {
		return controllerutil.OperationResultNone, fmt.Errorf("failed to hash MultiClusterService spec: %w", err)
	}
	desiredMCS.Annotations[SpecHashAnnotation] = hash.SHA256Hex(specData)

	desiredObject, err := toUnstructured(desiredMCS)
	if err != nil {
		return controllerutil.OperationResultNone, err
	}

	// CreateOrUpdate requires an object containing only its identity before it
	// fetches existing state; the normalized desired fields are applied below.
	mcs := desiredObject.DeepCopy()
	mcs.Object = map[string]any{}
	mcs.SetGroupVersionKind(desiredObject.GroupVersionKind())
	mcs.SetName(desiredObject.GetName())
	mcs.SetNamespace(desiredObject.GetNamespace())

	log.FromContext(ctx).Info("Trying to create or update MultiClusterService for secret propagation")
	operation, err := controllerutil.CreateOrUpdate(ctx, m.client, mcs, func() error {
		// Keep the previous no-op rule to avoid repeated updates caused by API
		// defaulting or irrelevant differences in the stored spec.
		if labels.IstioVersion(desiredObject.GetLabels()) == labels.IstioVersion(mcs.GetLabels()) &&
			desiredObject.GetAnnotations()[SpecHashAnnotation] == mcs.GetAnnotations()[SpecHashAnnotation] {
			return nil
		}

		mcs.Object["spec"] = desiredObject.DeepCopy().Object["spec"]
		mcs.SetLabels(desiredObject.GetLabels())

		annotations := mcs.GetAnnotations()
		if annotations == nil {
			annotations = make(map[string]string)
		}

		for _, key := range []string{SpecHashAnnotation, RootBundleHashAnnotation, CASecretHashAnnotation} {
			if value, ok := desiredMCS.Annotations[key]; ok {
				annotations[key] = value
			} else {
				delete(annotations, key)
			}
		}

		mcs.SetAnnotations(annotations)
		return nil
	})
	if err != nil {
		if errors.IsAlreadyExists(err) {
			return controllerutil.OperationResultCreated, nil
		}
		return controllerutil.OperationResultNone, fmt.Errorf("failed to reconcile MultiClusterService resource: %w", err)
	}
	return operation, nil
}

func (m *RemoteSecretPropagationManager) TryDelete(ctx context.Context, req ctrl.Request) error {
	log := log.FromContext(ctx)

	name := MultiClusterServiceName(req.Name, req.Namespace)
	if err := m.waitForRootBundleHandoff(ctx, name); err != nil {
		return err
	}

	if err := m.tryDeleteDeprecatedPropagationMCS(ctx, req.Name, req.Namespace); err != nil {
		log.Error(err, "Failed to delete deprecated MultiClusterService for secret propagation")
	}

	mcs := &kcmv1beta1.MultiClusterService{
		ObjectMeta: metav1.ObjectMeta{
			Name: name,
		},
	}

	log.Info("Trying to delete MultiClusterService for secret propagation")
	if err := m.client.Delete(ctx, mcs); err != nil {
		if errors.IsNotFound(err) {
			log.Info("MultiClusterService already deleted")
			return nil
		}
		return fmt.Errorf("failed to delete MultiClusterService: %w", err)
	}

	m.sendDeletionEvent(req)
	log.Info("MultiClusterService successfully deleted")

	return nil
}

func (m *RemoteSecretPropagationManager) getMultiClusterService(ctx context.Context, name string) (*kcmv1beta1.MultiClusterService, error) {
	mcs := new(kcmv1beta1.MultiClusterService)
	if err := m.client.Get(ctx, types.NamespacedName{Name: name}, mcs); err != nil {
		if errors.IsNotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to get MultiClusterService %q: %w", name, err)
	}
	return mcs, nil
}

// ReconcileRootBundle gives the public trust bundle one release owner per member cluster.
func (m *RemoteSecretPropagationManager) ReconcileRootBundle(ctx context.Context, bundleHash string) error {
	const identifier = "RootBundleData"
	mcs := &kcmv1beta1.MultiClusterService{
		ObjectMeta: metav1.ObjectMeta{
			Name: RootBundleMultiClusterServiceName,
			Labels: map[string]string{
				labels.K0rdentIstioVersionLabel: istio.ReleaseVersion,
				labels.ManagedByLabel:           labels.ManagedByIstioOperator,
			},
			Annotations: map[string]string{RootBundleHashAnnotation: bundleHash},
		},
		Spec: kcmv1beta1.MultiClusterServiceSpec{
			ClusterSelector: metav1.LabelSelector{
				MatchLabels: map[string]string{labels.IstioRoleLabel: labels.IstioRoleLabelMemberValue},
			},
			DependsOn: []string{GetNamespaceMultiClusterServiceName()},
			ServiceSpec: kcmv1beta1.ServiceSpec{
				Priority: rootBundlePriority,
				Reload:   true,
				Services: []kcmv1beta1.Service{{
					Name:      RootBundleSecretName,
					Namespace: istio.IstioSystemNamespace,
					Template:  istio.ServiceTemplateName("propagation"),
					Values:    withSourceRevision(utils.MustPropagationServiceValuesYAML(identifier), bundleHash),
				}},
				TemplateResourceRefs: []addoncontrollerv1beta1.TemplateResourceRef{{
					Identifier: identifier,
					Resource: corev1.ObjectReference{
						APIVersion: "v1",
						Kind:       "Secret",
						Name:       RootBundleSecretName,
						Namespace:  istio.IstioSystemNamespace,
					},
				}},
			},
		},
	}
	_, err := m.reconcileMultiClusterService(ctx, mcs)
	return err
}

// waitForRootBundleHandoff keeps legacy claims in place until the shared MCS
// takes over the same Helm release on every cluster still targeted by them.
func (m *RemoteSecretPropagationManager) waitForRootBundleHandoff(ctx context.Context, name string) error {
	legacy, err := m.getMultiClusterService(ctx, name)
	if err != nil || legacy == nil || legacy.Annotations[RootBundleHashAnnotation] == "" {
		return err
	}

	selector, err := metav1.LabelSelectorAsSelector(&legacy.Spec.ClusterSelector)
	if err != nil {
		return fmt.Errorf("invalid legacy MultiClusterService %q selector: %w", name, err)
	}
	targets := new(kcmv1beta1.ClusterDeploymentList)
	if err := m.client.List(ctx, targets, client.MatchingLabelsSelector{Selector: selector}); err != nil {
		return fmt.Errorf("failed to list legacy MultiClusterService %q targets: %w", name, err)
	}

	bundle, err := m.getMultiClusterService(ctx, RootBundleMultiClusterServiceName)
	if err != nil {
		return err
	}
	for _, target := range targets.Items {
		if target.DeletionTimestamp.IsZero() && !deployedOn(bundle, &target) {
			return fmt.Errorf("waiting for root bundle release handoff on cluster %s/%s", target.Namespace, target.Name)
		}
	}
	return nil
}

func (m *RemoteSecretPropagationManager) generateMultiClusterService(cd *kcmv1beta1.ClusterDeployment) *kcmv1beta1.MultiClusterService {
	// One per-cluster MCS ships both discovery and CA material.
	remoteIdentifier := "RemoteSecretData"
	caIdentifier := "CASecretData"
	remoteSecretName := remotesecret.GetRemoteSecretName(cd.Name, cd.Namespace)
	remoteValuesYAML := utils.MustPropagationServiceValuesYAML(remoteIdentifier)
	if !utils.IsInMesh(cd) {
		// Clusters without a mesh label must not share discovery credentials with
		// other clusters, so the remote secret is only delivered to the cluster itself.
		remoteValuesYAML = utils.MustSelfScopedPropagationServiceValuesYAML(remoteIdentifier, cd.Namespace, cd.Name)
	}
	caSecretName := cert.GetCASecretName(cd.Name, cd.Namespace)
	caValuesYAML := utils.MustScopedCAPropagationServiceValuesYAML(caIdentifier, cd.Namespace, cd.Name)

	mcs := &kcmv1beta1.MultiClusterService{
		ObjectMeta: metav1.ObjectMeta{
			Name: MultiClusterServiceName(cd.Name, cd.Namespace),
			Labels: map[string]string{
				labels.ClusterNameLabel:         cd.Name,
				labels.ClusterNamespaceLabel:    cd.Namespace,
				labels.K0rdentIstioVersionLabel: istio.ReleaseVersion,
				labels.ManagedByLabel:           labels.ManagedByIstioOperator,
			},
		},
		Spec: kcmv1beta1.MultiClusterServiceSpec{
			ClusterSelector: metav1.LabelSelector{
				MatchLabels: map[string]string{
					labels.IstioRoleLabel: labels.IstioRoleLabelMemberValue,
				},
			},
			DependsOn: []string{
				GetNamespaceMultiClusterServiceName(),
			},
			ServiceSpec: kcmv1beta1.ServiceSpec{
				Services: []kcmv1beta1.Service{
					{
						Name:      remoteSecretName,
						Namespace: istio.IstioSystemNamespace,
						Template:  istio.ServiceTemplateName("propagation"),
						Values:    remoteValuesYAML,
					},
					{
						Name:      caSecretName,
						Namespace: istio.IstioSystemNamespace,
						Template:  istio.ServiceTemplateName("propagation"),
						Values:    caValuesYAML,
					},
				},
				Reload: true,
				// Refs are required so template rendering fails fast if source
				// management secrets are missing.
				TemplateResourceRefs: []addoncontrollerv1beta1.TemplateResourceRef{
					{
						Identifier: remoteIdentifier,
						Resource: corev1.ObjectReference{
							APIVersion: "v1",
							Kind:       "Secret",
							Name:       remoteSecretName,
							Namespace:  istio.IstioSystemNamespace,
						},
					},
					{
						Identifier: caIdentifier,
						Resource: corev1.ObjectReference{
							APIVersion: "v1",
							Kind:       "Secret",
							Name:       caSecretName,
							Namespace:  istio.IstioSystemNamespace,
						},
					},
				},
			},
		},
	}

	if utils.IsInMesh(cd) {
		// If cluster is in mesh, set selector to propagate only to clusters in same mesh
		mcs.Spec.ClusterSelector.MatchLabels[labels.IstioMeshLabel] = cd.Labels[labels.IstioMeshLabel]
	} else {
		mcs.Spec.ClusterSelector.MatchExpressions = []metav1.LabelSelectorRequirement{
			{
				Key:      labels.IstioMeshLabel,
				Operator: metav1.LabelSelectorOpDoesNotExist,
			},
		}
	}

	return mcs
}

func (m *RemoteSecretPropagationManager) desiredMultiClusterService(ctx context.Context, cd *kcmv1beta1.ClusterDeployment) (*kcmv1beta1.MultiClusterService, error) {
	mcs := m.generateMultiClusterService(cd)
	caSecretName := cert.GetCASecretName(cd.Name, cd.Namespace)
	caPEM, err := m.readRequiredSecretKey(ctx, caSecretName, corev1.TLSCertKey, "cluster CA")
	if err != nil {
		return nil, err
	}

	revision := hash.SHA256Hex(caPEM)
	mcs.Annotations = map[string]string{CASecretHashAnnotation: revision}
	for i := range mcs.Spec.ServiceSpec.Services {
		service := &mcs.Spec.ServiceSpec.Services[i]
		if service.Name == caSecretName {
			service.Values = withSourceRevision(service.Values, revision)
		}
	}
	return mcs, nil
}

// Global values let KCM observe a new generation when the source changes,
// without adding fields to the propagation chart's schema.
func withSourceRevision(values, revision string) string {
	return fmt.Sprintf("%s\nglobal:\n  istioPropagationSourceRevision: %q\n", values, revision)
}

// readRequiredSecretKey retrieves non-empty Secret data and identifies the
// missing source in any returned error.
func (m *RemoteSecretPropagationManager) readRequiredSecretKey(ctx context.Context, secretName, dataKey, description string) ([]byte, error) {
	secret := new(corev1.Secret)
	if err := m.client.Get(ctx, types.NamespacedName{
		Name:      secretName,
		Namespace: istio.IstioSystemNamespace,
	}, secret); err != nil {
		return nil, fmt.Errorf("failed to get %s Secret: %w", description, err)
	}

	value := secret.Data[dataKey]
	if len(value) == 0 {
		return nil, fmt.Errorf("%s Secret %q has no %s data", description, secretName, dataKey)
	}

	return value, nil
}

// IsDeployed checks the shared trust bundle and the cluster's CA MCS independently.
func (m *RemoteSecretPropagationManager) IsDeployed(ctx context.Context, cd *kcmv1beta1.ClusterDeployment, rootBundleHash string) (bool, error) {
	bundle, err := m.getMultiClusterService(ctx, RootBundleMultiClusterServiceName)
	if err != nil || !deployedOn(bundle, cd) || bundle.Annotations[RootBundleHashAnnotation] != rootBundleHash {
		return false, err
	}

	mcs, err := m.getMultiClusterService(ctx, MultiClusterServiceName(cd.Name, cd.Namespace))
	if err != nil || !deployedOn(mcs, cd) {
		return false, err
	}

	caPEM, err := m.readRequiredSecretKey(ctx, cert.GetCASecretName(cd.Name, cd.Namespace), corev1.TLSCertKey, "cluster CA")
	if err != nil {
		return false, err
	}
	return mcs.Annotations[CASecretHashAnnotation] == hash.SHA256Hex(caPEM), nil
}

func deployedOn(mcs *kcmv1beta1.MultiClusterService, cd *kcmv1beta1.ClusterDeployment) bool {
	if mcs == nil || mcs.Status.ObservedGeneration < mcs.Generation {
		return false
	}
	for _, cluster := range mcs.Status.MatchingClusters {
		if cluster.ObjectReference != nil &&
			cluster.Name == cd.Name &&
			cluster.Namespace == cd.Namespace &&
			cluster.Deployed {
			return true
		}
	}
	return false
}

// tryDeleteDeprecatedPropagationMCS attempts to delete the MultiClusterService created by older versions of the operator for secret propagation,
// which had a different naming scheme. This is needed to ensure cleanup of the old MCS.
func (m *RemoteSecretPropagationManager) tryDeleteDeprecatedPropagationMCS(ctx context.Context, name, namespace string) error {
	mcs := new(kcmv1beta1.MultiClusterService)
	if err := m.client.Get(ctx, types.NamespacedName{
		Name: getDeprecatedMultiClusterServiceName(name, namespace),
	}, mcs); err != nil {
		return client.IgnoreNotFound(err)
	}

	if !utils.IsResourceCreatedByOperator(mcs) {
		return nil
	}

	return m.client.Delete(ctx, mcs)
}

func (m *RemoteSecretPropagationManager) sendMissingMeshLabelEvent(cd *kcmv1beta1.ClusterDeployment) {
	record.Warnf(
		cd,
		utils.GetEventsAnnotations(cd),
		"IstioMeshLabelMissing",
		"Cluster has no '%s' label: its remote secret is not shared with other clusters. Set the label to join a mesh",
		labels.IstioMeshLabel,
	)
}

func (m *RemoteSecretPropagationManager) sendUpdateEvent(cd *kcmv1beta1.ClusterDeployment) {
	record.Eventf(
		cd,
		utils.GetEventsAnnotations(cd),
		"MultiClusterServiceUpdated",
		"MultiClusterService '%s' for secret propagation is successfully updated",
		MultiClusterServiceName(cd.Name, cd.Namespace),
	)
}

func (m *RemoteSecretPropagationManager) sendCreationEvent(cd *kcmv1beta1.ClusterDeployment) {
	record.Eventf(
		cd,
		utils.GetEventsAnnotations(cd),
		"MultiClusterServiceCreated",
		"MultiClusterService '%s' for secret propagation is successfully created",
		MultiClusterServiceName(cd.Name, cd.Namespace),
	)
}

func (m *RemoteSecretPropagationManager) sendDeletionEvent(req ctrl.Request) {
	cd := utils.GetClusterDeploymentStub(req.Name, req.Namespace)
	record.Eventf(
		cd,
		nil,
		"MultiClusterServiceDeleted",
		"MultiClusterService '%s' for secret propagation is successfully deleted",
		MultiClusterServiceName(req.Name, req.Namespace),
	)
}

func getDeprecatedMultiClusterServiceName(clusterName, namespace string) string {
	name := multiClusterServiceKey(clusterName, namespace)
	return hash.WithPrefix("remote-secret-propagation", name, hash.FnvHash)
}

// multiClusterServiceKey returns the canonical "namespace-name" key for the given cluster.
func multiClusterServiceKey(clusterName, namespace string) string {
	return fmt.Sprintf("%s-%s", namespace, clusterName)
}

// MultiClusterServiceName returns the unique hashed name for the MultiClusterService
// managing secret propagation for the given cluster.
func MultiClusterServiceName(clusterName, namespace string) string {
	name := multiClusterServiceKey(clusterName, namespace)
	return hash.WithPrefix("istio-secrets-propagation", name, hash.AdlerHash)
}

func GetNamespaceMultiClusterServiceName() string {
	return fmt.Sprintf("%s-namespace", istio.IstioReleaseName)
}
