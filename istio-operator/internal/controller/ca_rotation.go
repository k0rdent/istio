package controller

import (
	"bytes"
	"context"
	"crypto/x509"
	"fmt"
	"maps"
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
	client                client.Client                                                               // Management-cluster Kubernetes client.
	certManager           *cert.CertManager                                                           // Issues and renews managed certificates.
	propagation           *multicluster.RemoteSecretPropagationManager                                // Distributes trust and intermediate Secrets.
	leafLifetime          time.Duration                                                               // Maximum wait for leaves signed by a retiring root to expire.
	managementClusterName string                                                                      // Cluster identity used for self-management certificates.
	selfManagementEnabled bool                                                                        // Whether management is also reconciled as a mesh member.
	rootCAManaged         bool                                                                        // Disables automated root rollover for externally owned roots.
	recoverExpiredChain   bool                                                                        // Allows automatic cutover when existing trust has already expired.
	workloadClient        client.Client                                                               // Uncached management client used to restart injected workloads.
	clusterClientFor      func(context.Context, *kcmv1beta1.ClusterDeployment) (client.Client, error) // Opens a member-cluster client.
	wake                  chan struct{}                                                               // Coalesces requests for immediate reconciliation.
	now                   func() time.Time                                                            // Clock source, replaceable by tests.
}

// rootState holds the active and staged roots and the root currently used
// to validate or issue certificates during reconciliation.
type rootState struct {
	activeRoot   *x509.Certificate // Root currently configured as the signing CA.
	stagedSecret *corev1.Secret    // Secret containing a cert-manager replacement root.
	stagedRoot   *x509.Certificate // Parsed replacement root, if it has been issued.
	targetRoot   *x509.Certificate // Valid root certificates must chain to during this pass.
}

// hasPendingReplacement reports whether cert-manager staged a root different
// from the active signing root.
func (r rootState) hasPendingReplacement() bool {
	return r.stagedRoot != nil && r.activeRoot != nil && !bytes.Equal(r.activeRoot.Raw, r.stagedRoot.Raw)
}

// trustBundleState contains the persisted public roots and their stable revision.
type trustBundleState struct {
	secret *corev1.Secret      // Durable Secret containing public trust only.
	roots  []*x509.Certificate // Parsed roots currently published to consumers.
	hash   string              // Stable revision used to trigger dependent rollouts.
}

// clusterPropagationState tracks which member clusters have applied the current
// trust bundle and CA Secret, along with any propagation blockers.
type clusterPropagationState struct {
	deployments []kcmv1beta1.ClusterDeployment // Participating member clusters.
	ready       map[string]bool                // Per-cluster deployment state keyed by namespace/name.
	blockers    []string                       // Propagation failures or pending deployments.
}

// certificateMigrationState summarizes intermediate and control-plane
// certificate migration progress for the current root.
type certificateMigrationState struct {
	allMigrated  bool                // True only when every managed intermediate and leaf is current.
	localReady   bool                // Management intermediates and control-plane leaves are current.
	memberReady  map[string]bool     // Per-member intermediates and propagation are current.
	localSigners []*x509.Certificate // Valid management-cluster intermediates for leaf verification.
	blockers     []string            // Certificates requiring owner action or waiting on issuance.
}

// NewCARotationManager creates the restart-safe reconciler for management and
// member-cluster CA trust and certificate transitions.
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
		recoverExpiredChain:   true,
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

// WithExpiredChainRecovery configures whether an already-expired CA hierarchy is
// replaced automatically instead of requiring the manual recovery procedure.
func (m *CARotationManager) WithExpiredChainRecovery(enabled bool) *CARotationManager {
	m.recoverExpiredChain = enabled
	return m
}

// WithWorkloadClient sets the client used to restart management-cluster
// workloads during expired-chain recovery; it should not be cache-backed.
func (m *CARotationManager) WithWorkloadClient(workloadClient client.Client) *CARotationManager {
	m.workloadClient = workloadClient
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

// Start periodically reconciles CA rollover and responds to explicit wakeups
// until the supplied context is cancelled.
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

// reconcile advances the managed-root rollover only after trust and dependent
// certificates are ready; external-root installations process manual triggers only.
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
	if err := m.propagation.ReconcileRootBundle(ctx, bundle.hash); err != nil {
		return fmt.Errorf("failed to reconcile root bundle propagation: %w", err)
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

	recoveryState, err := m.reconcileExpiredChainRecovery(ctx, roots.targetRoot, bundle, clusterState, migration, now)
	if err != nil {
		return err
	}
	if recoveryState.active {
		m.setRotationState(ctx, bundle.secret, recoveryState.phase, formatStatusMessage(recoveryState.phase, recoveryState.message, bundle.roots))
		return nil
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

// advancePostMigrationPhase waits for migration and leaf expiry before retiring
// previous roots, then records completion once consumers converge.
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

// rolloutPhaseForBundle preserves the retirement phase while a single-root
// bundle is still propagating after old roots were removed.
func rolloutPhaseForBundle(bundleSecret *corev1.Secret, roots []*x509.Certificate) string {
	if len(roots) == 1 && bundleSecret.Annotations[CARotationPhaseAnnotation] == PhaseTrustBundleRetirementRollout {
		return PhaseTrustBundleRetirementRollout
	}
	return PhaseTrustBundleRollout
}

// formatStatusMessage includes the earliest root expiry unless trust retirement
// is already underway.
func formatStatusMessage(phase, message string, roots []*x509.Certificate) string {
	if phase == PhaseTrustBundleRetirementRollout {
		return message
	}
	return withRootExpiry(message, roots)
}

// loadRootState validates active and staged root Secrets and selects the valid
// root that should anchor the current transition.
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

// readRootSecret loads and validates a root key pair; an empty staged Secret is
// treated as not yet issued when allowEmptyKey is true.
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

// ensureTrustBundle builds a deterministic overlap bundle, preserving valid
// existing roots and bootstrapping legacy trust when the durable Secret is absent.
func (m *CARotationManager) ensureTrustBundle(
	ctx context.Context,
	currentRoot,
	activeRoot,
	stagedRoot *x509.Certificate,
	now time.Time,
) (*trustBundleState, error) {
	key := types.NamespacedName{
		Name:      istio.RootBundleSecretName,
		Namespace: istio.IstioSystemNamespace,
	}

	existingSecret := new(corev1.Secret)
	err := m.client.Get(ctx, key, existingSecret)
	if err != nil && !apierrors.IsNotFound(err) {
		return nil, fmt.Errorf("failed to read Istio root trust bundle: %w", err)
	}
	bundleMissing := apierrors.IsNotFound(err)

	roots, recoverExpired, err := m.collectTrustedRoots(ctx, bundleMissing, existingSecret.Data[istio.RootCertPEMKey], currentRoot, activeRoot, stagedRoot, now)
	if err != nil {
		return nil, err
	}

	orderedRoots, bundlePEM, err := cert.EncodeCertificatesDeterministic(roots)
	if err != nil {
		return nil, err
	}

	var recoveryToken string
	if recoverExpired {
		recoveryToken = now.UTC().Format(time.RFC3339)
		if bundleMissing || pendingTrigger(existingSecret.Annotations, CAExpiredChainRecoveryAnnotation, CAExpiredChainRecoveryHandledAnnotation) == "" {
			log.FromContext(ctx).Info("existing Istio CA hierarchy is signed by an expired root; starting automatic expired-chain recovery")
		}
	}

	persisted, err := m.persistTrustBundle(ctx, key, bundleMissing, existingSecret.Data[istio.RootCertPEMKey], bundlePEM, recoveryToken)
	if err != nil {
		return nil, err
	}

	return &trustBundleState{
		secret: persisted,
		roots:  orderedRoots,
		hash:   hash.SHA256Hex(bundlePEM),
	}, nil
}

// collectTrustedRoots merges valid current, staged, and previously trusted roots.
// It also reports whether bootstrap found trust that has already expired and
// must be replaced by automatic expired-chain recovery.
func (m *CARotationManager) collectTrustedRoots(
	ctx context.Context,
	bundleMissing bool,
	existingPEM []byte,
	currentRoot, activeRoot, stagedRoot *x509.Certificate,
	now time.Time,
) (map[string]*x509.Certificate, bool, error) {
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
			return nil, false, fmt.Errorf("existing root trust bundle is invalid: %w", err)
		}

		var expiredRoots []*x509.Certificate
		hasValidPreviousRoot := false
		for _, candidate := range previousRoots {
			if cert.IsValidRootAt(candidate, now) {
				addValidRoot(candidate)
				hasValidPreviousRoot = true
			} else if cert.IsSelfSignedCA(candidate) {
				expiredRoots = append(expiredRoots, candidate)
			}
		}

		recoverExpired, err := m.checkExistingBundleExpiredRoots(ctx, roots, activeRoot, expiredRoots, hasValidPreviousRoot, now)
		if err != nil {
			return nil, false, err
		}
		return roots, recoverExpired, nil
	}

	recoverExpired, err := m.bootstrapExistingRoots(ctx, roots, addValidRoot, now)
	if err != nil {
		return nil, false, err
	}
	if !recoverExpired && activeRoot != nil && !cert.IsValidRootAt(activeRoot, now) {
		if m.recoverExpiredChain {
			recoverExpired = true
		} else {
			return nil, false, fmt.Errorf(
				"degraded CA hierarchy: active root CA expired at %s; follow the documented recovery procedure",
				activeRoot.NotAfter.UTC().Format(time.RFC3339),
			)
		}
	}
	return roots, recoverExpired, nil
}

// checkExistingBundleExpiredRoots detects when an existing trust bundle or active
// root has expired, or when an intermediate still chains to an expired root from
// the bundle. When automatic recovery is disabled, it returns a degraded-hierarchy
// error instead of replacing expired trust silently.
func (m *CARotationManager) checkExistingBundleExpiredRoots(
	ctx context.Context,
	roots map[string]*x509.Certificate,
	activeRoot *x509.Certificate,
	expiredRoots []*x509.Certificate,
	hasValidPreviousRoot bool,
	now time.Time,
) (bool, error) {
	if activeRoot != nil && !cert.IsValidRootAt(activeRoot, now) {
		if m.recoverExpiredChain {
			return true, nil
		}
		return false, fmt.Errorf(
			"degraded CA hierarchy: active root CA expired at %s; follow the documented recovery procedure",
			activeRoot.NotAfter.UTC().Format(time.RFC3339),
		)
	}

	if !hasValidPreviousRoot {
		if m.recoverExpiredChain {
			return true, nil
		}
		if earliest := cert.EarliestExpiry(expiredRoots); !earliest.IsZero() {
			return false, fmt.Errorf(
				"degraded CA hierarchy: existing root trust bundle has no valid root CAs (expired at %s); follow the documented recovery procedure",
				earliest.UTC().Format(time.RFC3339),
			)
		}
		return false, fmt.Errorf("degraded CA hierarchy: existing root trust bundle has no valid root CAs; follow the documented recovery procedure")
	}

	if len(expiredRoots) == 0 {
		return false, nil
	}

	intermediates, err := m.collectExistingIntermediates(ctx, func([]*x509.Certificate) {})
	if err != nil {
		return false, err
	}
	for _, intermediate := range intermediates {
		if hasSigningRoot(intermediate, roots) {
			continue
		}
		if expiredSigner := findSigningSliceRoot(intermediate, expiredRoots); expiredSigner != nil {
			if m.recoverExpiredChain {
				return true, nil
			}
			return false, fmt.Errorf(
				"degraded CA hierarchy: existing intermediate %q is signed by an expired root CA (expired at %s); follow the documented recovery procedure",
				intermediate.Subject.CommonName,
				expiredSigner.NotAfter.UTC().Format(time.RFC3339),
			)
		}
	}
	return false, nil
}

// bootstrapExistingRoots recovers still-valid roots from legacy trust resources.
// An intermediate signed by an expired root has no trust left to preserve, so
// it is reported for automatic recovery when enabled; an unknown signer still
// blocks migration because replacing the root could break working trust.
func (m *CARotationManager) bootstrapExistingRoots(
	ctx context.Context,
	roots map[string]*x509.Certificate,
	addValidRoot func(*x509.Certificate),
	now time.Time,
) (bool, error) {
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
		return false, fmt.Errorf("failed to read existing Istio root ConfigMap: %w", err)
	}

	intermediates, err := m.collectExistingIntermediates(ctx, recordCandidateRoots)
	if err != nil {
		return false, err
	}

	recoverExpired := false
	for _, intermediate := range intermediates {
		if !cert.IsValidAt(intermediate, now) {
			continue
		}

		if hasSigningRoot(intermediate, roots) {
			continue
		}

		if expiredSigner := findSigningSliceRoot(intermediate, expiredRoots); expiredSigner != nil {
			if m.recoverExpiredChain {
				recoverExpired = true
				continue
			}
			return false, fmt.Errorf(
				"degraded CA hierarchy: existing intermediate %q is signed by an expired root CA (expired at %s); follow the documented recovery procedure",
				intermediate.Subject.CommonName,
				expiredSigner.NotAfter.UTC().Format(time.RFC3339),
			)
		}

		return false, fmt.Errorf(
			"degraded CA hierarchy: unable to recover a root CA that signs existing intermediate %q; preserving trust requires manual recovery",
			intermediate.Subject.CommonName,
		)
	}
	return recoverExpired, nil
}

// collectExistingIntermediates finds legacy and managed CA Secrets and records
// any root certificates they contain for trust-bundle recovery.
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

// isLegacyOrManagedCASecretName identifies CA-related Secrets eligible for
// one-time recovery of pre-controller trust state.
func isLegacyOrManagedCASecretName(name string) bool {
	if name == istio.RootCASecretName() || name == istio.StagedRootCASecretName() || name == istio.RootBundleSecretName {
		return false
	}
	return strings.HasPrefix(name, "istio-ca-secret-") ||
		(strings.HasPrefix(name, istio.IstioReleaseName+"-") && strings.HasSuffix(name, "-ca")) ||
		name == "istiod-tls"
}

// hasSigningRoot reports whether any candidate root verifies the intermediate.
func hasSigningRoot(intermediate *x509.Certificate, roots map[string]*x509.Certificate) bool {
	for _, root := range roots {
		if intermediate.CheckSignatureFrom(root) == nil {
			return true
		}
	}
	return false
}

// findSigningSliceRoot returns the candidate root that signed the intermediate,
// if one is present.
func findSigningSliceRoot(intermediate *x509.Certificate, roots []*x509.Certificate) *x509.Certificate {
	for _, root := range roots {
		if intermediate.CheckSignatureFrom(root) == nil {
			return root
		}
	}
	return nil
}

// persistTrustBundle creates or patches the public-only bundle and marks it as
// operator-managed without changing unrelated metadata.
func (m *CARotationManager) persistTrustBundle(
	ctx context.Context,
	key types.NamespacedName,
	bundleMissing bool,
	existingPEM, desiredPEM []byte,
	recoveryToken string,
) (*corev1.Secret, error) {
	desiredData := map[string][]byte{
		istio.RootCertPEMKey: desiredPEM,
		istio.CACertKey:      append([]byte(nil), desiredPEM...),
	}
	if bundleMissing {
		var annotations map[string]string
		if recoveryToken != "" {
			annotations = map[string]string{CAExpiredChainRecoveryAnnotation: recoveryToken}
		}
		secret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:        key.Name,
				Namespace:   key.Namespace,
				Labels:      map[string]string{labels.ManagedByLabel: labels.ManagedByIstioOperator},
				Annotations: annotations,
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

	needsRecoveryAnnotation := recoveryToken != "" &&
		pendingTrigger(current.Annotations, CAExpiredChainRecoveryAnnotation, CAExpiredChainRecoveryHandledAnnotation) == ""
	bundleChanged := !bytes.Equal(existingPEM, desiredPEM) || !bytes.Equal(current.Data[istio.CACertKey], desiredPEM)
	metadataChanged := current.Type != corev1.SecretTypeOpaque ||
		current.Labels[labels.ManagedByLabel] != labels.ManagedByIstioOperator ||
		needsRecoveryAnnotation
	if !bundleChanged && !metadataChanged {
		return current, nil
	}

	base := current.DeepCopy()
	current.Data = desiredData
	current.Type = corev1.SecretTypeOpaque
	if bundleChanged && current.Annotations != nil {
		delete(current.Annotations, CARotationRetireAtAnnotation)
	}
	if needsRecoveryAnnotation {
		if current.Annotations == nil {
			current.Annotations = map[string]string{}
		}
		current.Annotations[CAExpiredChainRecoveryAnnotation] = recoveryToken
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

// activateStagedRoot copies validated staged signing material into the active
// root Secret after the staged root is trusted.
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

// cloneSecretData makes a deep copy so mutations cannot alias Secret data bytes.
func cloneSecretData(data map[string][]byte) map[string][]byte {
	cloned := make(map[string][]byte, len(data))
	for key, value := range data {
		cloned[key] = append([]byte(nil), value...)
	}
	return cloned
}

// reconcileClusterPropagation requests per-cluster CA Secrets and checks them
// alongside the shared trust bundle on each member.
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

// listMemberClusterDeployments returns deployments participating in an Istio mesh.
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

// reconcileCertificates checks every root-issued intermediate and refreshes
// managed control-plane leaves after local signer migration is complete.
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

	state := &certificateMigrationState{allMigrated: true, memberReady: make(map[string]bool, len(clusterState.deployments))}
	for i := range clusterState.deployments {
		cd := &clusterState.deployments[i]
		key := clusterKey(cd.Namespace, cd.Name)
		state.memberReady[key] = clusterState.ready[key]
	}
	localIntermediatesReady := true

	for i := range intermediates {
		certificate := &intermediates[i]
		isLocal := m.isLocalCertificate(certificate)
		cd := clusterDeploymentForCertificate(clusterState.deployments, certificate)

		intermediate, blocker, err := m.readIssuedCertificate(ctx, certificate)
		if err != nil {
			return nil, err
		}
		if blocker != "" {
			state.allMigrated = false
			if isLocal {
				localIntermediatesReady = false
			} else if cd != nil {
				state.memberReady[clusterKey(cd.Namespace, cd.Name)] = false
			}
			state.blockers = append(state.blockers, blocker)
			continue
		}

		if cert.ChainsToRootAt(intermediate, targetRoot, now) {
			if isLocal {
				state.localSigners = append(state.localSigners, intermediate)
				continue
			}
			if cd == nil || !clusterState.ready[clusterKey(cd.Namespace, cd.Name)] {
				state.allMigrated = false
			}
			continue
		}

		state.allMigrated = false
		if isLocal {
			localIntermediatesReady = false
		} else if cd != nil {
			state.memberReady[clusterKey(cd.Namespace, cd.Name)] = false
		}
		m.reissueIntermediateIfReady(ctx, certificate, isLocal, bundle, clusterState, state)
	}

	state.localReady = localIntermediatesReady
	if localIntermediatesReady && len(state.localSigners) > 0 {
		if err := m.reconcileLocalControlPlaneLeafCerts(ctx, targetRoot, state, now); err != nil {
			return nil, err
		}
	}
	return state, nil
}

// readIssuedCertificate loads the Certificate's output Secret and returns a
// parsed leaf/intermediate or a user-facing blocker when it is not ready.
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

// reissueIntermediateIfReady renews an outdated managed intermediate only after
// its cluster has deployed the replacement trust bundle.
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

// reconcileLocalControlPlaneLeafCerts refreshes management-cluster Istiod and
// CSR leaf certificates against the active local signer and root.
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
		state.localReady = false
	}
	if blocker != "" {
		state.blockers = append(state.blockers, blocker)
	}
	return nil
}

// signersFingerprint returns an order-independent revision for active signer certificates.
func signersFingerprint(signers []*x509.Certificate) string {
	fps := make([]string, 0, len(signers))
	for _, s := range signers {
		fps = append(fps, cert.Fingerprint(s))
	}
	sort.Strings(fps)
	return hash.SHA256Hex([]byte(strings.Join(fps, ":")))
}

// localTrustReady verifies management CSR/Istiod rollouts, root ConfigMap, and
// webhook CA bundles before signer changes are activated.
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

// isCSRDeployment matches the cert-manager-istio-csr deployment across release names.
func isCSRDeployment(deployment *appsv1.Deployment) bool {
	for _, container := range deployment.Spec.Template.Spec.Containers {
		if strings.Contains(container.Name, "cert-manager-istio-csr") {
			return true
		}
	}
	return strings.Contains(deployment.Name, "cert-manager-istio-csr")
}

// isIstiodDeployment matches Istiod by its standard app label.
func isIstiodDeployment(deployment *appsv1.Deployment) bool {
	return deployment.Labels["app"] == "istiod"
}

// rolloutDeployment requests a restart for matching deployments when a revision changes.
func (m *CARotationManager) rolloutDeployment(
	ctx context.Context,
	matches func(*appsv1.Deployment) bool,
	annotationKey, desiredValue string,
) (bool, error) {
	return rolloutDeploymentWithAnnotations(ctx, m.client, matches, map[string]string{annotationKey: desiredValue})
}

// rolloutDeploymentWithAnnotations patches pod-template annotations and reports
// readiness only after every matching deployment completes its rollout.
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
			maps.Copy(deployment.Spec.Template.Annotations, desiredAnnotations)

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

// isDeploymentRolloutComplete checks observed generation and replica availability.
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

// webhookTrustReady checks that Istio admission webhooks trust exactly the
// expected roots, preventing premature retirement or stale trust.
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

// isIstiodWebhook identifies Istiod-backed admission webhook services.
func isIstiodWebhook(service *admissionregistrationv1.ServiceReference) bool {
	return service != nil && service.Namespace == istio.IstioSystemNamespace &&
		(service.Name == "istiod" || strings.HasPrefix(service.Name, istio.IstioReleaseName))
}

// rootIssuedIntermediateCertificates lists intermediate Certificates signed by
// the active root Issuer, excluding the root and staged-root Certificates.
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

// isLocalCertificate distinguishes management-cluster issuances from member-cluster CAs.
func (m *CARotationManager) isLocalCertificate(certificate *cmv1.Certificate) bool {
	if certificate.Annotations[istio.HelmReleaseNameAnnotation] == istio.IstioReleaseName &&
		certificate.Annotations[istio.HelmReleaseNamespaceAnnotation] == certificate.Namespace {
		return true
	}
	return m.selfManagementEnabled &&
		certificate.Labels[labels.ClusterNameLabel] == m.managementClusterName &&
		certificate.Labels[labels.ClusterNamespaceLabel] == istio.IstioSystemNamespace
}

// clusterDeploymentForCertificate resolves the member deployment from a
// Certificate's cluster identity labels.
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

// retirePreviousRoots replaces an overlap bundle with only the active root once
// migration and the leaf-drain window have completed.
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

// setRotationState persists user-facing phase diagnostics and starts the leaf
// retention timer when entering the drain phase.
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

// retainPeriodElapsed reports whether the persisted minimum leaf-drain deadline has passed.
func retainPeriodElapsed(secret *corev1.Secret, now time.Time) bool {
	if secret.Annotations == nil || secret.Annotations[CARotationRetireAtAnnotation] == "" {
		return false
	}
	retireAt, err := time.Parse(time.RFC3339, secret.Annotations[CARotationRetireAtAnnotation])
	return err == nil && !now.Before(retireAt)
}

// clusterKey builds the namespace-qualified key used for per-cluster progress maps.
func clusterKey(namespace, name string) string {
	return namespace + "/" + name
}

// withRootExpiry appends the earliest trusted-root expiry to progress diagnostics.
func withRootExpiry(message string, roots []*x509.Certificate) string {
	earliest := cert.EarliestExpiry(roots)
	if earliest.IsZero() {
		return message
	}
	return fmt.Sprintf("%s; oldest root CA expires at %s", message, earliest.UTC().Format(time.RFC3339))
}

var _ interface{ Start(context.Context) error } = (*CARotationManager)(nil)
