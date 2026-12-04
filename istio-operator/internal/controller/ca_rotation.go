package controller

import (
	"bytes"
	"context"
	"crypto/x509"
	"fmt"
	"sort"
	"strings"
	"time"

	kcmv1beta1 "github.com/K0rdent/kcm/api/v1beta1"
	cmv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	"github.com/k0rdent/istio/istio-operator/internal/controller/istio"
	"github.com/k0rdent/istio/istio-operator/internal/controller/istio/cert"
	"github.com/k0rdent/istio/istio-operator/internal/controller/istio/multicluster"
	"github.com/k0rdent/istio/istio-operator/internal/hash"
	"github.com/k0rdent/istio/istio-operator/internal/k8s"
	"github.com/k0rdent/istio/istio-operator/internal/labels"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8slabels "k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/selection"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

const (
	caRotationInterval = 20 * time.Second

	// Rotation status annotations persisted on the durable root trust bundle Secret.
	CARotationPhaseAnnotation    = "k0rdent.mirantis.com/istio-ca-rotation-phase"
	CARotationMessageAnnotation  = "k0rdent.mirantis.com/istio-ca-rotation-message"
	CARotationUpdatedAnnotation  = "k0rdent.mirantis.com/istio-ca-rotation-updated"
	CARotationRetireAtAnnotation = "k0rdent.mirantis.com/istio-ca-retire-old-roots-at"

	// Pod template annotations used to coordinate rolling restarts on trust/signer changes.
	caBundlePodHashAnnotation = "k0rdent.mirantis.com/ca-root-bundle-hash"
	caIssuerPodHashAnnotation = "k0rdent.mirantis.com/ca-issuer-cert-hash"

	// Rotation phases reported on CARotationPhaseAnnotation.
	PhaseTrustBundleRollout           = "trust-bundle-rollout"
	PhaseRootActivation               = "root-activation"
	PhaseIntermediateReissuance       = "intermediate-reissuance"
	PhaseLeafDrain                    = "leaf-drain"
	PhaseTrustBundleRetirementRollout = "trust-bundle-retirement-rollout"
	PhaseComplete                     = "complete"
)

// +kubebuilder:rbac:groups="",resources=configmaps,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=secrets,verbs=create;delete;get;list;patch;update;watch
// +kubebuilder:rbac:groups=apps,resources=deployments,verbs=get;list;patch;watch
// +kubebuilder:rbac:groups=admissionregistration.k8s.io,resources=mutatingwebhookconfigurations;validatingwebhookconfigurations,verbs=get;list;watch
// +kubebuilder:rbac:groups=cert-manager.io,resources=certificates,verbs=create;delete;get;list;patch;update;watch
// +kubebuilder:rbac:groups=cert-manager.io,resources=certificates/status,verbs=get;patch;update
// +kubebuilder:rbac:groups=k0rdent.mirantis.com,resources=credentials;regions,verbs=get;list;watch
// +kubebuilder:rbac:groups=k0rdent.mirantis.com,resources=multiclusterservices,verbs=create;delete;get;list;patch;update;watch

// CARotationManager performs a restart-safe, overlap-first CA rollover. It keeps
// the prior root trusted until every managed intermediate has moved to the new
// root, every target has received its CA Secret, and existing leaf certificates
// have had time to expire.
type CARotationManager struct {
	client                client.Client
	certManager           *cert.CertManager
	propagation           *multicluster.RemoteSecretPropagationManager
	leafLifetime          time.Duration
	managementClusterName string
	selfManagementEnabled bool
	rootCAManaged         bool
	clusterClientFor      func(context.Context, *kcmv1beta1.ClusterDeployment) (client.Client, error)
	wake                  chan struct{}
	now                   func() time.Time
}

type rootState struct {
	activeRoot   *x509.Certificate
	stagedSecret *corev1.Secret
	stagedRoot   *x509.Certificate
	targetRoot   *x509.Certificate
}

func (r rootState) hasPendingReplacement() bool {
	return r.stagedRoot != nil && r.activeRoot != nil && !bytes.Equal(r.activeRoot.Raw, r.stagedRoot.Raw)
}

type trustBundleState struct {
	secret *corev1.Secret
	roots  []*x509.Certificate
	hash   string
}

type clusterPropagationState struct {
	deployments []kcmv1beta1.ClusterDeployment
	ready       map[string]bool
	blockers    []string
}

type certificateMigrationState struct {
	allMigrated  bool
	localSigners []*x509.Certificate
	blockers     []string
}

func NewCARotationManager(
	k8sClient client.Client,
	certManager *cert.CertManager,
	propagation *multicluster.RemoteSecretPropagationManager,
	leafLifetime time.Duration,
	managementClusterName string,
	selfManagementEnabled bool,
) *CARotationManager {
	return &CARotationManager{
		client:                k8sClient,
		certManager:           certManager,
		propagation:           propagation,
		leafLifetime:          leafLifetime,
		managementClusterName: managementClusterName,
		selfManagementEnabled: selfManagementEnabled,
		rootCAManaged:         true,
		clusterClientFor: func(ctx context.Context, cd *kcmv1beta1.ClusterDeployment) (client.Client, error) {
			kubeClient, err := k8s.NewClusterClient(ctx, k8sClient, cd)
			if err != nil {
				return nil, err
			}
			return kubeClient.Client, nil
		},
		wake: make(chan struct{}, 1),
		now:  time.Now,
	}
}

// WithRootCAManaged configures whether this manager runs the managed-root rollover workflow.
// When false, only explicit manual intermediate/leaf rotation triggers are processed.
func (m *CARotationManager) WithRootCAManaged(managed bool) *CARotationManager {
	m.rootCAManaged = managed
	return m
}

// Trigger requests an immediate reconciliation pass without blocking the caller.
func (m *CARotationManager) Trigger() {
	if m == nil || m.wake == nil {
		return
	}
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

func (m *CARotationManager) Start(ctx context.Context) error {
	logger := log.FromContext(ctx).WithName("istio-ca-rotation")
	ticker := time.NewTicker(caRotationInterval)
	defer ticker.Stop()

	for {
		if err := m.reconcile(ctx); err != nil {
			logger.Error(err, "Istio CA rotation reconciliation failed")
		}
		select {
		case <-ctx.Done():
			return nil
		case <-m.wake:
		case <-ticker.C:
		}
	}
}

func (m *CARotationManager) reconcile(ctx context.Context) error {
	now := m.now()
	if !m.rootCAManaged {
		return m.reconcileExternalCAManualRotations(ctx, now)
	}

	roots, err := m.loadRootState(ctx, now)
	if err != nil {
		return err
	}
	bundle, err := m.ensureTrustBundle(ctx, roots.targetRoot, roots.activeRoot, roots.stagedRoot, now)
	if err != nil {
		return err
	}

	if roots.activeRoot == nil {
		if err := m.activateStagedRoot(ctx, roots.stagedSecret); err != nil {
			return err
		}
		m.setRotationState(ctx, bundle.secret, PhaseRootActivation, "initialized the active root CA after creating its public trust bundle")
		return nil
	}

	stagingRoot, err := m.reconcileManualRootTrigger(ctx, bundle, &roots)
	if err != nil {
		return err
	}
	if stagingRoot {
		return nil
	}

	// Propagate updated trust bundles to member clusters early so child clusters
	// roll out overlap trust in parallel with the management cluster.
	clusterState, err := m.reconcileClusterPropagation(ctx, bundle.hash)
	if err != nil {
		return err
	}

	localReady, localMsg, err := m.localTrustReady(ctx, bundle.roots, bundle.hash)
	if err != nil {
		return err
	}
	if !localReady {
		phase := rolloutPhaseForBundle(bundle.secret, bundle.roots)
		m.setRotationState(ctx, bundle.secret, phase, formatStatusMessage(phase, localMsg, bundle.roots))
		return nil
	}

	if roots.hasPendingReplacement() {
		if err := m.activateStagedRoot(ctx, roots.stagedSecret); err != nil {
			return err
		}
		m.setRotationState(
			ctx,
			bundle.secret,
			PhaseRootActivation,
			withRootExpiry("replacement root is trusted locally; activated it for certificate issuance", bundle.roots),
		)
		return nil
	}

	migration, err := m.reconcileCertificates(ctx, roots.targetRoot, bundle, clusterState, now)
	if err != nil {
		return err
	}

	manualState, err := m.reconcileManualRotations(ctx, roots.targetRoot, bundle, clusterState, migration, now)
	if err != nil {
		return err
	}
	if manualState.active {
		m.setRotationState(ctx, bundle.secret, manualState.phase, formatStatusMessage(manualState.phase, manualState.message, bundle.roots))
		return nil
	}

	return m.advancePostMigrationPhase(ctx, roots.targetRoot, bundle, clusterState, migration, now)
}

func (m *CARotationManager) advancePostMigrationPhase(
	ctx context.Context,
	targetRoot *x509.Certificate,
	bundle *trustBundleState,
	clusterState *clusterPropagationState,
	migration *certificateMigrationState,
	now time.Time,
) error {
	if len(migration.blockers) > 0 || (len(clusterState.blockers) > 0 && (!migration.allMigrated || len(bundle.roots) > 1)) {
		blockers := append([]string(nil), clusterState.blockers...)
		blockers = append(blockers, migration.blockers...)
		blockers = append(blockers, withRootExpiry("complete migration before the oldest trusted root expires", bundle.roots))
		sort.Strings(blockers)
		m.setRotationState(ctx, bundle.secret, PhaseIntermediateReissuance, strings.Join(blockers, "; "))
		return nil
	}
	if !migration.allMigrated {
		m.setRotationState(ctx, bundle.secret, PhaseIntermediateReissuance, "waiting for all managed intermediates and control-plane certificates to chain to the current root")
		return nil
	}
	if len(clusterState.blockers) > 0 {
		sort.Strings(clusterState.blockers)
		m.setRotationState(ctx, bundle.secret, PhaseTrustBundleRetirementRollout, strings.Join(clusterState.blockers, "; "))
		return nil
	}

	if len(bundle.roots) > 1 && !retainPeriodElapsed(bundle.secret, now) {
		m.setRotationState(ctx, bundle.secret, PhaseLeafDrain, "waiting for leaf certificates signed by previous intermediates to expire")
		return nil
	}

	retired, err := m.retirePreviousRoots(ctx, targetRoot, bundle.secret)
	if err != nil {
		return err
	}
	if retired {
		m.setRotationState(
			ctx,
			bundle.secret,
			PhaseTrustBundleRetirementRollout,
			"previous roots removed from the trust bundle; waiting for all clusters and local webhook trust to converge",
		)
		return nil
	}

	m.setRotationState(ctx, bundle.secret, PhaseComplete, "all managed intermediates and trust consumers are using the current root")
	return nil
}

func rolloutPhaseForBundle(bundleSecret *corev1.Secret, roots []*x509.Certificate) string {
	if len(roots) == 1 && bundleSecret.Annotations[CARotationPhaseAnnotation] == PhaseTrustBundleRetirementRollout {
		return PhaseTrustBundleRetirementRollout
	}
	return PhaseTrustBundleRollout
}

func formatStatusMessage(phase, message string, roots []*x509.Certificate) string {
	if phase == PhaseTrustBundleRetirementRollout {
		return message
	}
	return withRootExpiry(message, roots)
}

func (m *CARotationManager) loadRootState(ctx context.Context, now time.Time) (rootState, error) {
	_, activeRoot, err := m.readRootSecret(ctx, istio.RootCASecretName(), false)
	if err != nil {
		return rootState{}, fmt.Errorf("failed to read active Istio root CA: %w", err)
	}
	stagedSecret, stagedRoot, err := m.readRootSecret(ctx, istio.StagedRootCASecretName(), true)
	if err != nil {
		return rootState{}, fmt.Errorf("failed to read staged Istio root CA: %w", err)
	}
	if stagedRoot != nil && !cert.IsValidRootAt(stagedRoot, now) {
		stagedSecret = nil
		stagedRoot = nil
	}
	if activeRoot == nil && stagedRoot == nil {
		return rootState{}, fmt.Errorf("neither the active nor staged Istio root CA Secret exists")
	}
	if activeRoot != nil && !cert.IsValidRootAt(activeRoot, now) && stagedRoot == nil {
		return rootState{}, fmt.Errorf(
			"active Istio root CA expired at %s and no valid staged replacement exists",
			activeRoot.NotAfter.UTC().Format(time.RFC3339),
		)
	}

	targetRoot := activeRoot
	if !cert.IsValidRootAt(targetRoot, now) {
		targetRoot = stagedRoot
	}
	if targetRoot == nil {
		return rootState{}, fmt.Errorf("neither the active Istio root CA nor its staged replacement is currently valid")
	}
	return rootState{
		activeRoot:   activeRoot,
		stagedSecret: stagedSecret,
		stagedRoot:   stagedRoot,
		targetRoot:   targetRoot,
	}, nil
}

func (m *CARotationManager) readRootSecret(ctx context.Context, name string, allowEmptyKey bool) (*corev1.Secret, *x509.Certificate, error) {
	secret := new(corev1.Secret)
	if err := m.client.Get(ctx, types.NamespacedName{Name: name, Namespace: istio.IstioSystemNamespace}, secret); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	if len(secret.Data[corev1.TLSPrivateKeyKey]) == 0 && allowEmptyKey {
		return nil, nil, nil
	}
	root, err := cert.ParseRootKeyPair(secret)
	if err != nil {
		return nil, nil, err
	}
	return secret, root, nil
}

func (m *CARotationManager) ensureTrustBundle(
	ctx context.Context,
	currentRoot *x509.Certificate,
	activeRoot, stagedRoot *x509.Certificate,
	now time.Time,
) (*trustBundleState, error) {
	key := types.NamespacedName{Name: istio.RootBundleSecretName, Namespace: istio.IstioSystemNamespace}
	existingSecret := new(corev1.Secret)
	err := m.client.Get(ctx, key, existingSecret)
	if err != nil && !apierrors.IsNotFound(err) {
		return nil, fmt.Errorf("failed to read Istio root trust bundle: %w", err)
	}
	bundleMissing := apierrors.IsNotFound(err)

	roots, err := m.collectTrustedRoots(ctx, bundleMissing, existingSecret.Data[istio.RootCertPEMKey], currentRoot, activeRoot, stagedRoot, now)
	if err != nil {
		return nil, err
	}

	orderedRoots, bundlePEM, err := cert.EncodeCertificatesDeterministic(roots)
	if err != nil {
		return nil, err
	}

	persisted, err := m.persistTrustBundle(ctx, key, bundleMissing, existingSecret.Data[istio.RootCertPEMKey], bundlePEM)
	if err != nil {
		return nil, err
	}
	return &trustBundleState{
		secret: persisted,
		roots:  orderedRoots,
		hash:   hash.SHA256Hex(bundlePEM),
	}, nil
}

func (m *CARotationManager) collectTrustedRoots(
	ctx context.Context,
	bundleMissing bool,
	existingPEM []byte,
	currentRoot, activeRoot, stagedRoot *x509.Certificate,
	now time.Time,
) (map[string]*x509.Certificate, error) {
	roots := make(map[string]*x509.Certificate)
	addValidRoot := func(candidate *x509.Certificate) {
		if cert.IsValidRootAt(candidate, now) {
			roots[cert.Fingerprint(candidate)] = candidate
		}
	}
	addValidRoot(currentRoot)
	addValidRoot(activeRoot)
	addValidRoot(stagedRoot)

	if !bundleMissing {
		previousRoots, err := cert.ParseCertificatesStrict(existingPEM)
		if err != nil {
			return nil, fmt.Errorf("existing root trust bundle is invalid: %w", err)
		}
		for _, candidate := range previousRoots {
			addValidRoot(candidate)
		}
		return roots, nil
	}

	if err := m.bootstrapExistingRoots(ctx, roots, addValidRoot, now); err != nil {
		return nil, err
	}
	return roots, nil
}

func (m *CARotationManager) bootstrapExistingRoots(
	ctx context.Context,
	roots map[string]*x509.Certificate,
	addValidRoot func(*x509.Certificate),
	now time.Time,
) error {
	var expiredRoots []*x509.Certificate
	recordCandidateRoots := func(candidates []*x509.Certificate) {
		for _, candidate := range candidates {
			if !cert.IsSelfSignedCA(candidate) {
				continue
			}
			if cert.IsValidRootAt(candidate, now) {
				addValidRoot(candidate)
			} else {
				expiredRoots = append(expiredRoots, candidate)
			}
		}
	}

	rootConfig := new(corev1.ConfigMap)
	if err := m.client.Get(ctx, types.NamespacedName{Name: istio.RootCertConfigMapName, Namespace: istio.IstioSystemNamespace}, rootConfig); err == nil {
		recordCandidateRoots(cert.ParseCertificates([]byte(rootConfig.Data[istio.RootCertPEMKey])))
	} else if !apierrors.IsNotFound(err) {
		return fmt.Errorf("failed to read existing Istio root ConfigMap: %w", err)
	}

	intermediates, err := m.collectExistingIntermediates(ctx, recordCandidateRoots)
	if err != nil {
		return err
	}

	for _, intermediate := range intermediates {
		if !cert.IsValidAt(intermediate, now) {
			continue
		}
		if hasSigningRoot(intermediate, roots) {
			continue
		}
		if expiredSigner := findSigningSliceRoot(intermediate, expiredRoots); expiredSigner != nil {
			return fmt.Errorf(
				"degraded CA hierarchy: existing intermediate %q is signed by an expired root CA (expired at %s); follow the documented recovery procedure",
				intermediate.Subject.CommonName,
				expiredSigner.NotAfter.UTC().Format(time.RFC3339),
			)
		}
		return fmt.Errorf(
			"degraded CA hierarchy: unable to recover a root CA that signs existing intermediate %q; preserving trust requires manual recovery",
			intermediate.Subject.CommonName,
		)
	}
	return nil
}

func (m *CARotationManager) collectExistingIntermediates(
	ctx context.Context,
	recordCandidateRoots func([]*x509.Certificate),
) ([]*x509.Certificate, error) {
	seenSecrets := make(map[string]struct{})
	var intermediates []*x509.Certificate

	inspectSecret := func(secret *corev1.Secret, strict bool) error {
		if _, seen := seenSecrets[secret.Name]; seen {
			return nil
		}
		seenSecrets[secret.Name] = struct{}{}

		parentPEM := secret.Data[istio.CACertKey]
		if len(parentPEM) == 0 {
			parentPEM = secret.Data[corev1.TLSCertKey]
		}
		if len(parentPEM) > 0 {
			if strict {
				parsed, err := cert.ParseCertificatesStrict(parentPEM)
				if err != nil {
					return fmt.Errorf("existing CA Secret %s/%s has invalid ca.crt: %w", secret.Namespace, secret.Name, err)
				}
				recordCandidateRoots(parsed)
			} else {
				recordCandidateRoots(cert.ParseCertificates(parentPEM))
			}
		}

		if len(secret.Data[corev1.TLSCertKey]) == 0 {
			return nil
		}
		parsed, err := cert.ParseFirstCertificate(secret.Data[corev1.TLSCertKey])
		if err != nil {
			if strict {
				return fmt.Errorf("existing CA Secret %s/%s has invalid tls.crt: %w", secret.Namespace, secret.Name, err)
			}
			return nil
		}
		if parsed.IsCA && !cert.IsSelfSignedCA(parsed) {
			intermediates = append(intermediates, parsed)
		}
		return nil
	}

	certList := new(cmv1.CertificateList)
	if err := m.client.List(ctx, certList, client.InNamespace(istio.IstioSystemNamespace)); err != nil {
		return nil, fmt.Errorf("failed to list existing certificates while bootstrapping the trust bundle: %w", err)
	}
	for i := range certList.Items {
		candidate := &certList.Items[i]
		if candidate.Spec.IssuerRef.Name != istio.RootCAIssuerName() {
			continue
		}
		secret := new(corev1.Secret)
		err := m.client.Get(ctx, types.NamespacedName{Name: candidate.Spec.SecretName, Namespace: candidate.Namespace}, secret)
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("failed to read existing CA Secret %s/%s: %w", candidate.Namespace, candidate.Spec.SecretName, err)
		}
		if err := inspectSecret(secret, true); err != nil {
			return nil, err
		}
	}

	secretList := new(corev1.SecretList)
	if err := m.client.List(ctx, secretList, client.InNamespace(istio.IstioSystemNamespace)); err != nil {
		return nil, fmt.Errorf("failed to list existing Secrets while bootstrapping the trust bundle: %w", err)
	}
	for i := range secretList.Items {
		secret := &secretList.Items[i]
		if !isLegacyOrManagedCASecretName(secret.Name) {
			continue
		}
		if err := inspectSecret(secret, false); err != nil {
			return nil, err
		}
	}
	return intermediates, nil
}

func isLegacyOrManagedCASecretName(name string) bool {
	if name == istio.RootCASecretName() || name == istio.StagedRootCASecretName() || name == istio.RootBundleSecretName {
		return false
	}
	return strings.HasPrefix(name, "istio-ca-secret-") ||
		(strings.HasPrefix(name, istio.IstioReleaseName+"-") && strings.HasSuffix(name, "-ca")) ||
		name == "istiod-tls"
}

func hasSigningRoot(intermediate *x509.Certificate, roots map[string]*x509.Certificate) bool {
	for _, root := range roots {
		if intermediate.CheckSignatureFrom(root) == nil {
			return true
		}
	}
	return false
}

func findSigningSliceRoot(intermediate *x509.Certificate, roots []*x509.Certificate) *x509.Certificate {
	for _, root := range roots {
		if intermediate.CheckSignatureFrom(root) == nil {
			return root
		}
	}
	return nil
}

func (m *CARotationManager) persistTrustBundle(
	ctx context.Context,
	key types.NamespacedName,
	bundleMissing bool,
	existingPEM, desiredPEM []byte,
) (*corev1.Secret, error) {
	desiredData := map[string][]byte{
		istio.RootCertPEMKey: desiredPEM,
		istio.CACertKey:      append([]byte(nil), desiredPEM...),
	}
	if bundleMissing {
		secret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      key.Name,
				Namespace: key.Namespace,
				Labels:    map[string]string{labels.ManagedByLabel: labels.ManagedByIstioOperator},
			},
			Type: corev1.SecretTypeOpaque,
			Data: desiredData,
		}
		if err := m.client.Create(ctx, secret); err != nil {
			return nil, fmt.Errorf("failed to create Istio root trust bundle: %w", err)
		}
		return secret, nil
	}

	current := new(corev1.Secret)
	if err := m.client.Get(ctx, key, current); err != nil {
		return nil, fmt.Errorf("failed to refresh Istio root trust bundle: %w", err)
	}
	bundleChanged := !bytes.Equal(existingPEM, desiredPEM) || !bytes.Equal(current.Data[istio.CACertKey], desiredPEM)
	metadataChanged := current.Type != corev1.SecretTypeOpaque ||
		current.Labels[labels.ManagedByLabel] != labels.ManagedByIstioOperator
	if !bundleChanged && !metadataChanged {
		return current, nil
	}

	base := current.DeepCopy()
	current.Data = desiredData
	current.Type = corev1.SecretTypeOpaque
	if bundleChanged && current.Annotations != nil {
		delete(current.Annotations, CARotationRetireAtAnnotation)
	}
	if current.Labels == nil {
		current.Labels = map[string]string{}
	}
	current.Labels[labels.ManagedByLabel] = labels.ManagedByIstioOperator
	if err := m.client.Patch(ctx, current, client.MergeFrom(base)); err != nil {
		return nil, fmt.Errorf("failed to update Istio root trust bundle: %w", err)
	}
	return current, nil
}

func (m *CARotationManager) activateStagedRoot(ctx context.Context, staged *corev1.Secret) error {
	if _, err := cert.ParseRootKeyPair(staged); err != nil {
		return fmt.Errorf("invalid staged Istio root Secret: %w", err)
	}

	key := types.NamespacedName{Name: istio.RootCASecretName(), Namespace: istio.IstioSystemNamespace}
	active := new(corev1.Secret)
	err := m.client.Get(ctx, key, active)
	if apierrors.IsNotFound(err) {
		active = &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      key.Name,
				Namespace: key.Namespace,
				Labels:    map[string]string{labels.ManagedByLabel: labels.ManagedByIstioOperator},
			},
			Type: corev1.SecretTypeTLS,
			Data: cloneSecretData(staged.Data),
		}
		if err := m.client.Create(ctx, active); err != nil {
			return fmt.Errorf("failed to initialize active Istio root Secret: %w", err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to read active Istio root Secret: %w", err)
	}
	if bytes.Equal(active.Data[corev1.TLSCertKey], staged.Data[corev1.TLSCertKey]) &&
		bytes.Equal(active.Data[corev1.TLSPrivateKeyKey], staged.Data[corev1.TLSPrivateKeyKey]) {
		return nil
	}

	base := active.DeepCopy()
	active.Data = cloneSecretData(staged.Data)
	active.Type = corev1.SecretTypeTLS
	active.OwnerReferences = nil
	if active.Labels == nil {
		active.Labels = map[string]string{}
	}
	active.Labels[labels.ManagedByLabel] = labels.ManagedByIstioOperator
	if err := m.client.Patch(ctx, active, client.MergeFrom(base)); err != nil {
		return fmt.Errorf("failed to activate staged Istio root Secret: %w", err)
	}
	return nil
}

func cloneSecretData(data map[string][]byte) map[string][]byte {
	cloned := make(map[string][]byte, len(data))
	for key, value := range data {
		cloned[key] = append([]byte(nil), value...)
	}
	return cloned
}

func (m *CARotationManager) reconcileClusterPropagation(ctx context.Context, bundleHash string) (*clusterPropagationState, error) {
	deployments, err := m.listMemberClusterDeployments(ctx)
	if err != nil {
		return nil, err
	}

	state := &clusterPropagationState{
		deployments: deployments,
		ready:       make(map[string]bool, len(deployments)),
	}
	for i := range deployments {
		cd := &deployments[i]
		if err := m.propagation.TryCreate(ctx, cd); err != nil {
			state.blockers = append(state.blockers, fmt.Sprintf("cluster %s/%s: %v", cd.Namespace, cd.Name, err))
			continue
		}
		ready, err := m.propagation.IsDeployed(ctx, cd, bundleHash)
		if err != nil {
			return nil, fmt.Errorf("failed to check CA propagation to cluster %s/%s: %w", cd.Namespace, cd.Name, err)
		}
		state.ready[clusterKey(cd.Namespace, cd.Name)] = ready
		if !ready {
			state.blockers = append(state.blockers, fmt.Sprintf("cluster %s/%s has not deployed the current trust bundle and CA Secret", cd.Namespace, cd.Name))
		}
	}
	return state, nil
}

func (m *CARotationManager) listMemberClusterDeployments(ctx context.Context) ([]kcmv1beta1.ClusterDeployment, error) {
	req, err := k8slabels.NewRequirement(labels.IstioRoleLabel, selection.In, istio.IstioRoleLabelExpectedValues)
	if err != nil {
		return nil, fmt.Errorf("failed to build Istio role label selector: %w", err)
	}
	clusterDeployments := new(kcmv1beta1.ClusterDeploymentList)
	if err := m.client.List(ctx, clusterDeployments, &client.ListOptions{
		LabelSelector: k8slabels.NewSelector().Add(*req),
	}); err != nil {
		return nil, fmt.Errorf("failed to list Istio member ClusterDeployments: %w", err)
	}
	return clusterDeployments.Items, nil
}

func (m *CARotationManager) reconcileCertificates(
	ctx context.Context,
	targetRoot *x509.Certificate,
	bundle *trustBundleState,
	clusterState *clusterPropagationState,
	now time.Time,
) (*certificateMigrationState, error) {
	intermediates, err := m.rootIssuedIntermediateCertificates(ctx)
	if err != nil {
		return nil, err
	}

	state := &certificateMigrationState{allMigrated: true}
	localIntermediatesReady := true

	for i := range intermediates {
		certificate := &intermediates[i]
		isLocal := m.isLocalCertificate(certificate)

		intermediate, blocker, err := m.readIssuedCertificate(ctx, certificate)
		if err != nil {
			return nil, err
		}
		if blocker != "" {
			state.allMigrated = false
			if isLocal {
				localIntermediatesReady = false
			}
			state.blockers = append(state.blockers, blocker)
			continue
		}

		if cert.ChainsToRootAt(intermediate, targetRoot, now) {
			if isLocal {
				state.localSigners = append(state.localSigners, intermediate)
				continue
			}
			cd := clusterDeploymentForCertificate(clusterState.deployments, certificate)
			if cd == nil || !clusterState.ready[clusterKey(cd.Namespace, cd.Name)] {
				state.allMigrated = false
			}
			continue
		}

		state.allMigrated = false
		if isLocal {
			localIntermediatesReady = false
		}
		m.reissueIntermediateIfReady(ctx, certificate, isLocal, bundle, clusterState, state)
	}

	if localIntermediatesReady && len(state.localSigners) > 0 {
		if err := m.reconcileLocalControlPlaneLeafCerts(ctx, targetRoot, state, now); err != nil {
			return nil, err
		}
	}
	return state, nil
}

func (m *CARotationManager) readIssuedCertificate(ctx context.Context, certificate *cmv1.Certificate) (*x509.Certificate, string, error) {
	secret := new(corev1.Secret)
	if err := m.client.Get(ctx, types.NamespacedName{
		Name:      certificate.Spec.SecretName,
		Namespace: certificate.Namespace,
	}, secret); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, fmt.Sprintf("certificate %s/%s has no issued Secret yet", certificate.Namespace, certificate.Name), nil
		}
		return nil, "", fmt.Errorf("failed to read CA Secret for certificate %s/%s: %w", certificate.Namespace, certificate.Name, err)
	}
	parsed, err := cert.ParseFirstCertificate(secret.Data[corev1.TLSCertKey])
	if err != nil {
		return nil, fmt.Sprintf("certificate %s/%s has no parseable tls.crt: %v", certificate.Namespace, certificate.Name, err), nil
	}
	return parsed, "", nil
}

func (m *CARotationManager) reissueIntermediateIfReady(
	ctx context.Context,
	certificate *cmv1.Certificate,
	isLocal bool,
	bundle *trustBundleState,
	clusterState *clusterPropagationState,
	state *certificateMigrationState,
) {
	if !isLocal {
		cd := clusterDeploymentForCertificate(clusterState.deployments, certificate)
		if cd == nil {
			state.blockers = append(state.blockers, fmt.Sprintf(
				"certificate %s/%s is not associated with a managed ClusterDeployment; verify ownership and reissue it against the current root",
				certificate.Namespace,
				certificate.Name,
			))
			return
		}
		if !clusterState.ready[clusterKey(cd.Namespace, cd.Name)] {
			return
		}
	} else {
		ready, message, err := m.localTrustReady(ctx, bundle.roots, bundle.hash)
		if err != nil {
			state.blockers = append(state.blockers, fmt.Sprintf("local trust verification failed: %v", err))
			return
		}
		if !ready {
			state.blockers = append(state.blockers, message)
			return
		}
	}

	if !cert.IsManagedByChartOrOperator(certificate) {
		state.blockers = append(state.blockers, fmt.Sprintf(
			"certificate %s/%s is externally managed and must be reissued by its owner",
			certificate.Namespace,
			certificate.Name,
		))
		return
	}
	if err := m.certManager.RenewManagedCertificate(ctx, certificate.Name); err != nil {
		state.blockers = append(state.blockers, fmt.Sprintf("certificate %s/%s renewal failed: %v", certificate.Namespace, certificate.Name, err))
	}
}

func (m *CARotationManager) reconcileLocalControlPlaneLeafCerts(
	ctx context.Context,
	targetRoot *x509.Certificate,
	state *certificateMigrationState,
	now time.Time,
) error {
	ready, _, blocker, err := m.reconcileClusterControlPlaneLeaves(
		ctx,
		m.client,
		"management",
		state.localSigners,
		[]*x509.Certificate{targetRoot},
		"",
		nil,
		now,
	)
	if err != nil {
		return err
	}
	if !ready {
		state.allMigrated = false
	}
	if blocker != "" {
		state.blockers = append(state.blockers, blocker)
	}
	return nil
}

func signersFingerprint(signers []*x509.Certificate) string {
	fps := make([]string, 0, len(signers))
	for _, s := range signers {
		fps = append(fps, cert.Fingerprint(s))
	}
	sort.Strings(fps)
	return hash.SHA256Hex([]byte(strings.Join(fps, ":")))
}

func (m *CARotationManager) localTrustReady(ctx context.Context, roots []*x509.Certificate, bundleHash string) (bool, string, error) {
	csrReady, err := m.rolloutDeployment(ctx, isCSRDeployment, caBundlePodHashAnnotation, bundleHash)
	if err != nil {
		return false, "", err
	}
	if !csrReady {
		return false, "waiting for cert-manager-istio-csr to reload the trust bundle", nil
	}

	rootConfig := new(corev1.ConfigMap)
	if err := m.client.Get(ctx, types.NamespacedName{Name: istio.RootCertConfigMapName, Namespace: istio.IstioSystemNamespace}, rootConfig); err != nil {
		if apierrors.IsNotFound(err) {
			return false, "waiting for cert-manager-istio-csr to publish istio-ca-root-cert", nil
		}
		return false, "", fmt.Errorf("failed to read Istio root ConfigMap: %w", err)
	}
	configRoots := cert.ParseCertificates([]byte(rootConfig.Data[istio.RootCertPEMKey]))
	if !cert.ContainsAllRoots(configRoots, roots) {
		return false, "istio-ca-root-cert does not yet contain the complete trust bundle", nil
	}
	if !cert.SameRootSet(configRoots, roots) {
		return false, "istio-ca-root-cert still contains retired root CAs", nil
	}

	istiodReady, err := m.rolloutDeployment(ctx, isIstiodDeployment, caBundlePodHashAnnotation, bundleHash)
	if err != nil {
		return false, "", err
	}
	if !istiodReady {
		return false, "waiting for Istiod to reload the trust bundle", nil
	}

	webhooksReady, webhookMsg, err := m.webhookTrustReady(ctx, roots)
	if err != nil {
		return false, "", err
	}
	if !webhooksReady {
		return false, webhookMsg, nil
	}
	return true, "", nil
}

func isCSRDeployment(deployment *appsv1.Deployment) bool {
	for _, container := range deployment.Spec.Template.Spec.Containers {
		if strings.Contains(container.Name, "cert-manager-istio-csr") {
			return true
		}
	}
	return strings.Contains(deployment.Name, "cert-manager-istio-csr")
}

func isIstiodDeployment(deployment *appsv1.Deployment) bool {
	return deployment.Labels["app"] == "istiod"
}

func (m *CARotationManager) rolloutDeployment(
	ctx context.Context,
	matches func(*appsv1.Deployment) bool,
	annotationKey, desiredValue string,
) (bool, error) {
	return rolloutDeploymentWithAnnotations(ctx, m.client, matches, map[string]string{annotationKey: desiredValue})
}

func rolloutDeploymentWithAnnotations(
	ctx context.Context,
	k8sClient client.Client,
	matches func(*appsv1.Deployment) bool,
	desiredAnnotations map[string]string,
) (bool, error) {
	deployments := new(appsv1.DeploymentList)
	if err := k8sClient.List(ctx, deployments, client.InNamespace(istio.IstioSystemNamespace)); err != nil {
		return false, fmt.Errorf("failed to list deployments in %q: %w", istio.IstioSystemNamespace, err)
	}
	found := false
	allReady := true
	for i := range deployments.Items {
		deployment := &deployments.Items[i]
		if !matches(deployment) {
			continue
		}
		found = true
		if deployment.Spec.Template.Annotations == nil {
			deployment.Spec.Template.Annotations = map[string]string{}
		}
		needsPatch := false
		for key, value := range desiredAnnotations {
			if deployment.Spec.Template.Annotations[key] != value {
				needsPatch = true
				break
			}
		}
		if needsPatch {
			base := deployment.DeepCopy()
			for key, value := range desiredAnnotations {
				deployment.Spec.Template.Annotations[key] = value
			}
			if err := k8sClient.Patch(ctx, deployment, client.MergeFrom(base)); err != nil {
				return false, fmt.Errorf("failed to restart deployment %s/%s for CA revision: %w", deployment.Namespace, deployment.Name, err)
			}
			allReady = false
			continue
		}
		if !isDeploymentRolloutComplete(deployment) {
			allReady = false
		}
	}
	return found && allReady, nil
}

func isDeploymentRolloutComplete(deployment *appsv1.Deployment) bool {
	desiredReplicas := int32(1)
	if deployment.Spec.Replicas != nil {
		desiredReplicas = *deployment.Spec.Replicas
	}
	return desiredReplicas > 0 &&
		deployment.Status.ObservedGeneration >= deployment.Generation &&
		deployment.Status.UpdatedReplicas == desiredReplicas &&
		deployment.Status.Replicas == desiredReplicas &&
		deployment.Status.AvailableReplicas == desiredReplicas
}

func (m *CARotationManager) webhookTrustReady(ctx context.Context, roots []*x509.Certificate) (bool, string, error) {
	mutating := new(admissionregistrationv1.MutatingWebhookConfigurationList)
	if err := m.client.List(ctx, mutating); err != nil {
		return false, "", fmt.Errorf("failed to list mutating webhook configurations: %w", err)
	}
	validating := new(admissionregistrationv1.ValidatingWebhookConfigurationList)
	if err := m.client.List(ctx, validating); err != nil {
		return false, "", fmt.Errorf("failed to list validating webhook configurations: %w", err)
	}

	found := false
	checkBundle := func(caBundle []byte) (bool, string) {
		parsed := cert.ParseCertificates(caBundle)
		if !cert.ContainsAllRoots(parsed, roots) {
			return false, "Istio admission webhook caBundle does not yet contain the complete trust bundle"
		}
		if !cert.SameRootSet(parsed, roots) {
			return false, "Istio admission webhook caBundle still contains retired root CAs"
		}
		return true, ""
	}

	for i := range mutating.Items {
		for _, webhook := range mutating.Items[i].Webhooks {
			if isIstiodWebhook(webhook.ClientConfig.Service) {
				found = true
				if ok, msg := checkBundle(webhook.ClientConfig.CABundle); !ok {
					return false, msg, nil
				}
			}
		}
	}
	for i := range validating.Items {
		for _, webhook := range validating.Items[i].Webhooks {
			if isIstiodWebhook(webhook.ClientConfig.Service) {
				found = true
				if ok, msg := checkBundle(webhook.ClientConfig.CABundle); !ok {
					return false, msg, nil
				}
			}
		}
	}
	if !found {
		return false, "waiting for Istio admission webhook configurations to be registered", nil
	}
	return true, "", nil
}

func isIstiodWebhook(service *admissionregistrationv1.ServiceReference) bool {
	return service != nil && service.Namespace == istio.IstioSystemNamespace &&
		(service.Name == "istiod" || strings.HasPrefix(service.Name, istio.IstioReleaseName))
}

func (m *CARotationManager) rootIssuedIntermediateCertificates(ctx context.Context) ([]cmv1.Certificate, error) {
	certificates := new(cmv1.CertificateList)
	if err := m.client.List(ctx, certificates, client.InNamespace(istio.IstioSystemNamespace)); err != nil {
		return nil, fmt.Errorf("failed to list Istio certificates: %w", err)
	}
	var result []cmv1.Certificate
	for _, certificate := range certificates.Items {
		if certificate.Spec.IsCA &&
			certificate.Spec.IssuerRef.Name == istio.RootCAIssuerName() &&
			certificate.Spec.SecretName != istio.RootCASecretName() &&
			certificate.Spec.SecretName != istio.StagedRootCASecretName() {
			result = append(result, certificate)
		}
	}
	return result, nil
}

func (m *CARotationManager) isLocalCertificate(certificate *cmv1.Certificate) bool {
	if certificate.Annotations[istio.HelmReleaseNameAnnotation] == istio.IstioReleaseName &&
		certificate.Annotations[istio.HelmReleaseNamespaceAnnotation] == certificate.Namespace {
		return true
	}
	return m.selfManagementEnabled &&
		certificate.Labels[labels.ClusterNameLabel] == m.managementClusterName &&
		certificate.Labels[labels.ClusterNamespaceLabel] == istio.IstioSystemNamespace
}

func clusterDeploymentForCertificate(deployments []kcmv1beta1.ClusterDeployment, certificate *cmv1.Certificate) *kcmv1beta1.ClusterDeployment {
	name := certificate.Labels[labels.ClusterNameLabel]
	namespace := certificate.Labels[labels.ClusterNamespaceLabel]
	if name == "" || namespace == "" {
		return nil
	}
	for i := range deployments {
		if deployments[i].Name == name && deployments[i].Namespace == namespace {
			return &deployments[i]
		}
	}
	return nil
}

func (m *CARotationManager) retirePreviousRoots(ctx context.Context, currentRoot *x509.Certificate, bundleSecret *corev1.Secret) (bool, error) {
	current := new(corev1.Secret)
	if err := m.client.Get(ctx, types.NamespacedName{Name: bundleSecret.Name, Namespace: bundleSecret.Namespace}, current); err != nil {
		return false, fmt.Errorf("failed to refresh root bundle before retiring roots: %w", err)
	}
	roots := cert.ParseCertificates(current.Data[istio.RootCertPEMKey])
	if len(roots) <= 1 {
		return false, nil
	}
	bundlePEM, err := cert.EncodeSingleCertificatePEM(currentRoot)
	if err != nil {
		return false, fmt.Errorf("failed to encode current root certificate: %w", err)
	}
	if bytes.Equal(bundlePEM, current.Data[istio.RootCertPEMKey]) {
		return false, nil
	}

	base := current.DeepCopy()
	current.Data[istio.RootCertPEMKey] = bundlePEM
	current.Data[istio.CACertKey] = append([]byte(nil), bundlePEM...)
	delete(current.Annotations, CARotationRetireAtAnnotation)
	if err := m.client.Patch(ctx, current, client.MergeFrom(base)); err != nil {
		return false, fmt.Errorf("failed to retire previous Istio roots: %w", err)
	}
	return true, nil
}

func (m *CARotationManager) setRotationState(ctx context.Context, secret *corev1.Secret, phase, message string) {
	now := m.now()
	current := new(corev1.Secret)
	if err := m.client.Get(ctx, types.NamespacedName{Name: secret.Name, Namespace: secret.Namespace}, current); err != nil {
		log.FromContext(ctx).Error(err, "failed to read root bundle to update rotation status")
		return
	}
	if current.Annotations == nil {
		current.Annotations = map[string]string{}
	}
	sameState := current.Annotations[CARotationPhaseAnnotation] == phase &&
		current.Annotations[CARotationMessageAnnotation] == message
	needsRetireTimestamp := phase == PhaseLeafDrain && current.Annotations[CARotationRetireAtAnnotation] == ""
	if sameState && !needsRetireTimestamp {
		return
	}

	base := current.DeepCopy()
	current.Annotations[CARotationPhaseAnnotation] = phase
	current.Annotations[CARotationMessageAnnotation] = message
	current.Annotations[CARotationUpdatedAnnotation] = now.UTC().Format(time.RFC3339)
	if needsRetireTimestamp {
		current.Annotations[CARotationRetireAtAnnotation] = now.Add(m.leafLifetime).UTC().Format(time.RFC3339)
	}
	if err := m.client.Patch(ctx, current, client.MergeFrom(base)); err != nil {
		log.FromContext(ctx).Error(err, "failed to persist Istio CA rotation status", "phase", phase, "message", message)
	}
	if phase == PhaseIntermediateReissuance || phase == PhaseTrustBundleRollout {
		log.FromContext(ctx).Info("Istio CA rotation progress update", "phase", phase, "details", message)
	}
}

func retainPeriodElapsed(secret *corev1.Secret, now time.Time) bool {
	if secret.Annotations == nil || secret.Annotations[CARotationRetireAtAnnotation] == "" {
		return false
	}
	retireAt, err := time.Parse(time.RFC3339, secret.Annotations[CARotationRetireAtAnnotation])
	return err == nil && !now.Before(retireAt)
}

func clusterKey(namespace, name string) string {
	return namespace + "/" + name
}

func withRootExpiry(message string, roots []*x509.Certificate) string {
	earliest := cert.EarliestExpiry(roots)
	if earliest.IsZero() {
		return message
	}
	return fmt.Sprintf("%s; oldest root CA expires at %s", message, earliest.UTC().Format(time.RFC3339))
}

var _ interface{ Start(context.Context) error } = (*CARotationManager)(nil)
