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
	"sigs.k8s.io/controller-runtime/pkg/log"
)

const (
	// SpecHashAnnotation stores a hash of the desired MultiClusterService spec and secret revisions,
	// so changes to mesh membership or CA material trigger an update.
	SpecHashAnnotation       = "k0rdent.mirantis.com/istio-spec-hash"
	RootBundleHashAnnotation = "k0rdent.mirantis.com/istio-root-bundle-hash"
	CASecretHashAnnotation   = "k0rdent.mirantis.com/istio-ca-secret-hash"
	RootBundleSecretName     = istio.RootBundleSecretName
)

type RemoteSecretPropagationManager struct {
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

	mcs, err := m.getMultiClusterService(ctx, clusterDeployment.Name, clusterDeployment.Namespace)
	if err != nil {
		return fmt.Errorf("failed to get MultiClusterService: %w", err)
	}

	if mcs != nil {
		log.Info("Trying to update MultiClusterService for secret propagation")

		if err := m.updateMultiClusterService(ctx, clusterDeployment, mcs); err != nil {
			return fmt.Errorf("failed to update MultiClusterService: %w", err)
		}

		return nil
	}

	log.Info("Trying to create MultiClusterService for secret propagation")
	if err := m.createMultiClusterService(ctx, clusterDeployment); err != nil {
		return fmt.Errorf("failed to create MultiClusterService resource: %w", err)
	}

	m.sendCreationEvent(clusterDeployment)
	log.Info("MultiClusterService successfully created")
	return nil
}

func (m *RemoteSecretPropagationManager) TryDelete(ctx context.Context, req ctrl.Request) error {
	log := log.FromContext(ctx)

	if err := m.tryDeleteDeprecatedPropagationMCS(ctx, req.Name, req.Namespace); err != nil {
		log.Error(err, "Failed to delete deprecated MultiClusterService for secret propagation")
	}

	mcs := &kcmv1beta1.MultiClusterService{
		ObjectMeta: metav1.ObjectMeta{
			Name: MultiClusterServiceName(req.Name, req.Namespace),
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

func (m *RemoteSecretPropagationManager) updateMultiClusterService(ctx context.Context, cd *kcmv1beta1.ClusterDeployment, oldMCS *kcmv1beta1.MultiClusterService) error {
	newMCS, err := m.desiredMultiClusterService(ctx, cd)
	if err != nil {
		return err
	}

	if labels.IstioVersion(newMCS.Labels) == labels.IstioVersion(oldMCS.Labels) &&
		newMCS.Annotations[SpecHashAnnotation] == oldMCS.Annotations[SpecHashAnnotation] {
		return nil
	}

	oldMCS.Spec = newMCS.Spec
	oldMCS.Labels = newMCS.Labels
	if oldMCS.Annotations == nil {
		oldMCS.Annotations = map[string]string{}
	}
	oldMCS.Annotations[SpecHashAnnotation] = newMCS.Annotations[SpecHashAnnotation]
	oldMCS.Annotations[RootBundleHashAnnotation] = newMCS.Annotations[RootBundleHashAnnotation]
	oldMCS.Annotations[CASecretHashAnnotation] = newMCS.Annotations[CASecretHashAnnotation]

	obj, err := toUnstructured(oldMCS)
	if err != nil {
		return err
	}
	if err := m.client.Update(ctx, obj); err != nil {
		return fmt.Errorf("failed to update MultiClusterService: %w", err)
	}

	m.sendUpdateEvent(cd)
	return nil
}

func (m *RemoteSecretPropagationManager) getMultiClusterService(ctx context.Context, name, namespace string) (*kcmv1beta1.MultiClusterService, error) {
	mcs := new(kcmv1beta1.MultiClusterService)
	if err := m.client.Get(ctx, types.NamespacedName{
		Name: MultiClusterServiceName(name, namespace),
	}, mcs); err != nil {
		if errors.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return mcs, nil
}

func (m *RemoteSecretPropagationManager) createMultiClusterService(ctx context.Context, cd *kcmv1beta1.ClusterDeployment) error {
	mcs, err := m.desiredMultiClusterService(ctx, cd)
	if err != nil {
		return err
	}
	obj, err := toUnstructured(mcs)
	if err != nil {
		return err
	}
	return client.IgnoreAlreadyExists(m.client.Create(ctx, obj))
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
	rootBundleIdentifier := "RootBundleData"
	rootBundleValuesYAML := utils.MustPropagationServiceValuesYAML(rootBundleIdentifier)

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
					{
						Name:      RootBundleSecretName,
						Namespace: istio.IstioSystemNamespace,
						Template:  istio.ServiceTemplateName("propagation"),
						Values:    rootBundleValuesYAML,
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
					{
						Identifier: rootBundleIdentifier,
						Resource: corev1.ObjectReference{
							APIVersion: "v1",
							Kind:       "Secret",
							Name:       RootBundleSecretName,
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

	mcs.Annotations = make(map[string]string, 3)

	return mcs
}

func (m *RemoteSecretPropagationManager) desiredMultiClusterService(ctx context.Context, cd *kcmv1beta1.ClusterDeployment) (*kcmv1beta1.MultiClusterService, error) {
	mcs := m.generateMultiClusterService(cd)

	rootPEM, err := m.readRequiredSecretKey(ctx, RootBundleSecretName, istio.RootCertPEMKey, "root trust bundle")
	if err != nil {
		return nil, err
	}
	caPEM, err := m.readRequiredSecretKey(ctx, cert.GetCASecretName(cd.Name, cd.Namespace), corev1.TLSCertKey, "cluster CA")
	if err != nil {
		return nil, err
	}

	mcs.Annotations[RootBundleHashAnnotation] = hash.SHA256Hex(rootPEM)
	mcs.Annotations[CASecretHashAnnotation] = hash.SHA256Hex(caPEM)

	specData, err := json.Marshal(mcs.Spec)
	if err != nil {
		return nil, fmt.Errorf("failed to hash MultiClusterService spec: %w", err)
	}
	mcs.Annotations[SpecHashAnnotation] = computeRevisionHash(specData, rootPEM, caPEM)
	return mcs, nil
}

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

func computeRevisionHash(parts ...[]byte) string {
	var buf []byte
	for i, part := range parts {
		if i > 0 {
			buf = append(buf, 0)
		}
		buf = append(buf, part...)
	}
	return hash.SHA256Hex(buf)
}

// IsDeployed reports whether the current MCS generation has completed on the
// target cluster with the requested root bundle and CA Secret revisions.
func (m *RemoteSecretPropagationManager) IsDeployed(ctx context.Context, cd *kcmv1beta1.ClusterDeployment, rootBundleHash string) (bool, error) {
	mcs, err := m.getMultiClusterService(ctx, cd.Name, cd.Namespace)
	if err != nil {
		return false, err
	}
	if mcs == nil || mcs.Status.ObservedGeneration < mcs.Generation ||
		mcs.Annotations[RootBundleHashAnnotation] != rootBundleHash {
		return false, nil
	}

	caPEM, err := m.readRequiredSecretKey(ctx, cert.GetCASecretName(cd.Name, cd.Namespace), corev1.TLSCertKey, "cluster CA")
	if err != nil {
		return false, err
	}
	if mcs.Annotations[CASecretHashAnnotation] != hash.SHA256Hex(caPEM) {
		return false, nil
	}

	for _, cluster := range mcs.Status.MatchingClusters {
		if cluster.ObjectReference != nil &&
			cluster.Name == cd.Name &&
			cluster.Namespace == cd.Namespace &&
			cluster.Deployed {
			return true, nil
		}
	}
	return false, nil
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
