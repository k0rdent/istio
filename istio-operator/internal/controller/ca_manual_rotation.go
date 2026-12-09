package controller

import (
	"context"
	"crypto/x509"
	"encoding/json"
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
	"github.com/k0rdent/istio/istio-operator/internal/labels"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	// Manual rotation trigger annotations accepted on Secret/k0rdent-istio-root-bundle and ClusterDeployment.
	CARotateRootAnnotation         = "k0rdent.mirantis.com/istio-ca-rotate-root"
	CARotateIntermediateAnnotation = "k0rdent.mirantis.com/istio-ca-rotate-intermediate"
	CARotateLeafAnnotation         = "k0rdent.mirantis.com/istio-ca-rotate-leaf"

	// Handled token annotations persisted on Secret/k0rdent-istio-root-bundle and per-cluster MultiClusterService.
	CARotateRootHandledAnnotation         = "k0rdent.mirantis.com/istio-ca-rotate-root-handled"
	CARotateIntermediateHandledAnnotation = "k0rdent.mirantis.com/istio-ca-rotate-intermediate-handled"
	CARotateLeafHandledAnnotation         = "k0rdent.mirantis.com/istio-ca-rotate-leaf-handled"

	// Internal per-target completion markers so mesh-wide triggers never collide with ClusterDeployment triggers
	// or repeat completed targets if the operator restarts while another cluster is offline.
	caRotateMgmtIntermediateHandledAnnotation   = "k0rdent.mirantis.com/istio-ca-rotate-mgmt-intermediate-handled"
	caRotateMgmtLeafHandledAnnotation           = "k0rdent.mirantis.com/istio-ca-rotate-mgmt-leaf-handled"
	caRotateBundleRootHandledAnnotation         = "k0rdent.mirantis.com/istio-ca-rotate-bundle-root-handled"
	caRotateBundleIntermediateHandledAnnotation = "k0rdent.mirantis.com/istio-ca-rotate-bundle-intermediate-handled"
	caRotateBundleLeafHandledAnnotation         = "k0rdent.mirantis.com/istio-ca-rotate-bundle-leaf-handled"
	caManualCheckpointAnnotation                = "k0rdent.mirantis.com/istio-ca-rotation-checkpoint"

	// Pod template annotation used to roll cert-manager-istio-csr during leaf-only rotation.
	caLeafRotateTokenPodAnnotation = "k0rdent.mirantis.com/ca-leaf-rotate-token"

	// Phase reported on Secret/k0rdent-istio-root-bundle while manual leaf rotation is in progress.
	PhaseLeafRotation = "leaf-rotation"

	RotateScopeAll        = "all"
	RotateScopeManagement = "management"

	missingCertificateFingerprint = "none"
)

// manualRotationState carries the aggregate status of a user-requested rotation.
type manualRotationState struct {
	active  bool   // Indicates that a trigger is still waiting or blocked.
	phase   string // Status phase exposed on the trust-bundle Secret.
	message string // Aggregated progress and blocker details.
}

// manualCheckpoint stores the trigger and pre-rotation certificate fingerprints
// needed to prove that a requested renewal produced new material.
type manualCheckpoint struct {
	Trigger   string            `json:"trigger"`             // Trigger identity currently being processed.
	Baselines map[string]string `json:"baselines,omitempty"` // Initial fingerprints used to detect newly issued certificates.
}

// parseScopedTrigger validates an "all:<token>" or "management:<token>" request
// and returns the selected target scope.
func parseScopedTrigger(annotationKey, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	scope, token, hasColon := strings.Cut(trimmed, ":")
	if hasColon && strings.TrimSpace(token) == "" {
		return "", fmt.Errorf("invalid %s value %q: token after %q must not be empty", annotationKey, raw, scope+":")
	}
	switch scope {
	case RotateScopeAll, RotateScopeManagement:
		return scope, nil
	default:
		return "", fmt.Errorf(
			"invalid %s value %q: expected %q or %q",
			annotationKey,
			raw,
			RotateScopeAll+":<token>",
			RotateScopeManagement+":<token>",
		)
	}
}

// pendingTrigger returns an unhandled trigger token, or an empty string when no
// work is pending.
func pendingTrigger(annotations map[string]string, triggerKey, handledKey string) string {
	token := strings.TrimSpace(annotations[triggerKey])
	if token == "" || token == strings.TrimSpace(annotations[handledKey]) {
		return ""
	}
	return token
}

// reconcileManualRootTrigger starts a root renewal only when no earlier root
// transition is still in progress.
func (m *CARotationManager) reconcileManualRootTrigger(
	ctx context.Context,
	bundle *trustBundleState,
	roots *rootState,
) (bool, error) {
	token := pendingTrigger(bundle.secret.Annotations, CARotateRootAnnotation, CARotateRootHandledAnnotation)
	if token == "" {
		return false, nil
	}

	triggerID := "root:" + token
	cp := loadCheckpoint(bundle.secret)
	if cp.Trigger != triggerID {
		// Defer starting a new manual root rotation if an earlier root rollover is still in flight.
		if roots.hasPendingReplacement() || len(bundle.roots) > 1 {
			return false, nil
		}
		var err error
		cp, err = m.ensureCheckpoint(ctx, bundle.secret, triggerID, map[string]string{
			"root": cert.Fingerprint(roots.activeRoot),
		})
		if err != nil {
			return false, err
		}
	}

	baseline := cp.Baselines["root"]
	stagedNewRoot := roots.stagedRoot != nil && cert.Fingerprint(roots.stagedRoot) != baseline
	activatedNewRoot := cert.Fingerprint(roots.activeRoot) != baseline
	if stagedNewRoot || activatedNewRoot {
		return false, nil
	}

	if err := m.certManager.RenewManagedCertificate(ctx, istio.RootCACertificateName()); err != nil {
		m.setRotationState(
			ctx,
			bundle.secret,
			PhaseTrustBundleRollout,
			formatStatusMessage(PhaseTrustBundleRollout, fmt.Sprintf("manual root CA rotation blocked: %v", err), bundle.roots),
		)
		return true, nil
	}
	m.setRotationState(
		ctx,
		bundle.secret,
		PhaseTrustBundleRollout,
		formatStatusMessage(PhaseTrustBundleRollout, "waiting for cert-manager to issue replacement root CA", bundle.roots),
	)
	return true, nil
}

// reconcileManualRotations completes a root-triggered migration or processes
// lower-tier triggers once root migration is safe.
func (m *CARotationManager) reconcileManualRotations(
	ctx context.Context,
	targetRoot *x509.Certificate,
	bundle *trustBundleState,
	clusterState *clusterPropagationState,
	migration *certificateMigrationState,
	now time.Time,
) (manualRotationState, error) {
	// Complete manual root rotation once the new root, all intermediates, and child leaves have converged.
	if rootToken := pendingTrigger(bundle.secret.Annotations, CARotateRootAnnotation, CARotateRootHandledAnnotation); rootToken != "" {
		triggerID := "root:" + rootToken
		cp := loadCheckpoint(bundle.secret)
		if cp.Trigger == triggerID && cert.Fingerprint(targetRoot) != cp.Baselines["root"] {
			if !migration.allMigrated || len(migration.blockers) > 0 || len(clusterState.blockers) > 0 {
				return manualRotationState{}, nil
			}
			state, err := m.completeManualRootChildLeaves(ctx, rootToken, targetRoot, bundle, clusterState, now)
			if err != nil {
				return manualRotationState{}, err
			}
			if state.active {
				return state, nil
			}
			if err := m.markHandled(ctx, bundle.secret, CARotateRootHandledAnnotation, rootToken, triggerID); err != nil {
				return manualRotationState{}, err
			}
		}
		return manualRotationState{}, nil
	}

	// Do not start lower-tier manual rotations while a root migration is still reissuing certificates.
	if !migration.allMigrated {
		return manualRotationState{}, nil
	}

	allowedRoots := []*x509.Certificate{targetRoot}
	return m.reconcileIntermediateAndLeafTriggers(ctx, allowedRoots, bundle, clusterState, migration.localSigners, now)
}

// completeManualRootChildLeaves refreshes member-cluster control-plane leaves
// signed by the replacement root before marking a root trigger handled.
func (m *CARotationManager) completeManualRootChildLeaves(
	ctx context.Context,
	rootToken string,
	targetRoot *x509.Certificate,
	bundle *trustBundleState,
	clusterState *clusterPropagationState,
	now time.Time,
) (manualRotationState, error) {
	var progress, blockers []string
	allDone := true
	allowedRoots := []*x509.Certificate{targetRoot}

	for i := range clusterState.deployments {
		cd := &clusterState.deployments[i]
		done, waitMsg, blocker, err := m.reconcileChildLeafTrigger(
			ctx,
			cd,
			"",
			caRotateBundleRootHandledAnnotation,
			rootToken,
			allowedRoots,
			bundle.hash,
			now,
		)
		if err != nil {
			return manualRotationState{}, err
		}
		if !done {
			allDone = false
		}
		if waitMsg != "" {
			progress = append(progress, waitMsg)
		}
		if blocker != "" {
			blockers = append(blockers, blocker)
		}
	}

	if allDone {
		return manualRotationState{}, nil
	}
	return summarizeManualState(PhaseIntermediateReissuance, progress, blockers), nil
}

// triggerAccumulator gathers per-target progress, blockers, and concurrency
// state while reconciling a set of manual requests.
type triggerAccumulator struct {
	progress           []string        // Informational waits, such as pending issuance or rollout.
	blockers           []string        // Failures requiring owner intervention.
	intermediateActive bool            // Prevents lower-tier leaf rotation during intermediate changes.
	leafActive         bool            // Tracks leaf-only rotation work for status selection.
	busyClusters       map[string]bool // Avoids overlapping bundle and per-cluster operations.
}

// add appends non-empty progress and blocker messages to the aggregate.
func (a *triggerAccumulator) add(waitMsg, blocker string) {
	appendFeedback(&a.progress, &a.blockers, waitMsg, blocker)
}

// reconcileIntermediateAndLeafTriggers processes mesh-wide and per-cluster
// intermediate or leaf requests without overlapping rotations on one cluster.
func (m *CARotationManager) reconcileIntermediateAndLeafTriggers(
	ctx context.Context,
	allowedRoots []*x509.Certificate,
	bundle *trustBundleState,
	clusterState *clusterPropagationState,
	localSigners []*x509.Certificate,
	now time.Time,
) (manualRotationState, error) {
	acc := &triggerAccumulator{
		busyClusters: make(map[string]bool, len(clusterState.deployments)),
	}

	if err := m.reconcileBundleIntermediateTrigger(ctx, acc, allowedRoots, bundle, clusterState, now); err != nil {
		return manualRotationState{}, err
	}
	if err := m.reconcileClusterIntermediateTriggers(ctx, acc, allowedRoots, bundle, clusterState, now); err != nil {
		return manualRotationState{}, err
	}
	if !acc.intermediateActive {
		if err := m.reconcileBundleLeafTrigger(ctx, acc, localSigners, allowedRoots, bundle, clusterState, now); err != nil {
			return manualRotationState{}, err
		}
	}
	if err := m.reconcileClusterLeafTriggers(ctx, acc, allowedRoots, bundle, clusterState, now); err != nil {
		return manualRotationState{}, err
	}

	if len(acc.progress) == 0 && len(acc.blockers) == 0 {
		return manualRotationState{}, nil
	}
	phase := PhaseIntermediateReissuance
	if !acc.intermediateActive && acc.leafActive {
		phase = PhaseLeafRotation
	}
	return summarizeManualState(phase, acc.progress, acc.blockers), nil
}

// reconcileBundleIntermediateTrigger applies the management or mesh-wide
// intermediate trigger stored on the root-bundle Secret.
func (m *CARotationManager) reconcileBundleIntermediateTrigger(
	ctx context.Context,
	acc *triggerAccumulator,
	allowedRoots []*x509.Certificate,
	bundle *trustBundleState,
	clusterState *clusterPropagationState,
	now time.Time,
) error {
	raw := pendingTrigger(bundle.secret.Annotations, CARotateIntermediateAnnotation, CARotateIntermediateHandledAnnotation)
	if raw == "" {
		return nil
	}
	acc.intermediateActive = true

	scope, err := parseScopedTrigger(CARotateIntermediateAnnotation, raw)
	if err != nil {
		acc.add("", err.Error())
		return nil
	}

	mgmtDone, waitMsg, blocker, err := m.reconcileManagementIntermediateTrigger(ctx, raw, allowedRoots, bundle, now)
	if err != nil {
		return err
	}
	acc.add(waitMsg, blocker)

	childrenDone := true
	if scope == RotateScopeAll {
		for i := range clusterState.deployments {
			cd := &clusterState.deployments[i]
			acc.busyClusters[clusterKey(cd.Namespace, cd.Name)] = true
			done, cWait, cBlocker, err := m.reconcileChildIntermediateTrigger(
				ctx,
				cd,
				"bundle-intermediate:"+raw,
				caRotateBundleIntermediateHandledAnnotation,
				raw,
				allowedRoots,
				bundle.hash,
				now,
			)
			if err != nil {
				return err
			}
			if !done {
				childrenDone = false
			}
			acc.add(cWait, cBlocker)
		}
	}

	if mgmtDone && childrenDone {
		if err := m.markHandled(ctx, bundle.secret, CARotateIntermediateHandledAnnotation, raw, "intermediate:"+raw); err != nil {
			return err
		}
		acc.intermediateActive = false
	}
	return nil
}

// reconcileClusterIntermediateTriggers processes individual ClusterDeployment
// intermediate requests not already covered by a mesh-wide trigger.
func (m *CARotationManager) reconcileClusterIntermediateTriggers(
	ctx context.Context,
	acc *triggerAccumulator,
	allowedRoots []*x509.Certificate,
	bundle *trustBundleState,
	clusterState *clusterPropagationState,
	now time.Time,
) error {
	for i := range clusterState.deployments {
		cd := &clusterState.deployments[i]
		key := clusterKey(cd.Namespace, cd.Name)
		if acc.busyClusters[key] {
			continue
		}
		mcs, err := m.getOrCreateClusterMCS(ctx, cd)
		if err != nil {
			if strings.TrimSpace(cd.Annotations[CARotateIntermediateAnnotation]) != "" {
				acc.intermediateActive = true
				acc.add("", fmt.Sprintf("cluster %s/%s: %v", cd.Namespace, cd.Name, err))
			}
			continue
		}
		token := pendingTriggerWithTarget(cd.Annotations, mcs.Annotations, CARotateIntermediateAnnotation, CARotateIntermediateHandledAnnotation)
		if token == "" {
			continue
		}
		acc.intermediateActive = true
		acc.busyClusters[key] = true
		done, waitMsg, blocker, err := m.reconcileChildIntermediateTrigger(
			ctx,
			cd,
			"cd-intermediate:"+token,
			CARotateIntermediateHandledAnnotation,
			token,
			allowedRoots,
			bundle.hash,
			now,
		)
		if err != nil {
			return err
		}
		if !done {
			acc.add(waitMsg, blocker)
		}
	}
	return nil
}

// reconcileBundleLeafTrigger applies the management or mesh-wide control-plane
// leaf trigger stored on the root-bundle Secret.
func (m *CARotationManager) reconcileBundleLeafTrigger(
	ctx context.Context,
	acc *triggerAccumulator,
	localSigners []*x509.Certificate,
	allowedRoots []*x509.Certificate,
	bundle *trustBundleState,
	clusterState *clusterPropagationState,
	now time.Time,
) error {
	raw := pendingTrigger(bundle.secret.Annotations, CARotateLeafAnnotation, CARotateLeafHandledAnnotation)
	if raw == "" {
		return nil
	}
	acc.leafActive = true

	scope, err := parseScopedTrigger(CARotateLeafAnnotation, raw)
	if err != nil {
		acc.add("", err.Error())
		return nil
	}

	mgmtDone, waitMsg, blocker, err := m.reconcileManagementLeafTrigger(ctx, raw, localSigners, allowedRoots, bundle, now)
	if err != nil {
		return err
	}
	acc.add(waitMsg, blocker)

	childrenDone := true
	if scope == RotateScopeAll {
		for i := range clusterState.deployments {
			cd := &clusterState.deployments[i]
			key := clusterKey(cd.Namespace, cd.Name)
			if acc.busyClusters[key] {
				childrenDone = false
				continue
			}
			acc.busyClusters[key] = true
			done, cWait, cBlocker, err := m.reconcileChildLeafTrigger(
				ctx,
				cd,
				"bundle-leaf:"+raw,
				caRotateBundleLeafHandledAnnotation,
				raw,
				allowedRoots,
				bundle.hash,
				now,
			)
			if err != nil {
				return err
			}
			if !done {
				childrenDone = false
			}
			acc.add(cWait, cBlocker)
		}
	}

	if mgmtDone && childrenDone {
		if err := m.markHandled(ctx, bundle.secret, CARotateLeafHandledAnnotation, raw, "leaf:"+raw); err != nil {
			return err
		}
		acc.leafActive = false
	}
	return nil
}

// reconcileClusterLeafTriggers processes individual ClusterDeployment leaf
// requests not already covered by another rotation.
func (m *CARotationManager) reconcileClusterLeafTriggers(
	ctx context.Context,
	acc *triggerAccumulator,
	allowedRoots []*x509.Certificate,
	bundle *trustBundleState,
	clusterState *clusterPropagationState,
	now time.Time,
) error {
	for i := range clusterState.deployments {
		cd := &clusterState.deployments[i]
		key := clusterKey(cd.Namespace, cd.Name)
		if acc.busyClusters[key] {
			continue
		}
		mcs, err := m.getOrCreateClusterMCS(ctx, cd)
		if err != nil {
			if strings.TrimSpace(cd.Annotations[CARotateLeafAnnotation]) != "" {
				acc.leafActive = true
				acc.add("", fmt.Sprintf("cluster %s/%s: %v", cd.Namespace, cd.Name, err))
			}
			continue
		}
		token := pendingTriggerWithTarget(cd.Annotations, mcs.Annotations, CARotateLeafAnnotation, CARotateLeafHandledAnnotation)
		if token == "" {
			continue
		}
		acc.leafActive = true
		done, waitMsg, blocker, err := m.reconcileChildLeafTrigger(
			ctx,
			cd,
			"cd-leaf:"+token,
			CARotateLeafHandledAnnotation,
			token,
			allowedRoots,
			bundle.hash,
			now,
		)
		if err != nil {
			return err
		}
		if !done {
			acc.add(waitMsg, blocker)
		}
	}
	return nil
}

// reconcileManagementIntermediateTrigger renews management intermediates,
// refreshes downstream leaves, and records completion after the material changes.
func (m *CARotationManager) reconcileManagementIntermediateTrigger(
	ctx context.Context,
	rawToken string,
	allowedRoots []*x509.Certificate,
	bundle *trustBundleState,
	now time.Time,
) (bool, string, string, error) {
	if strings.TrimSpace(bundle.secret.Annotations[caRotateMgmtIntermediateHandledAnnotation]) == rawToken {
		return true, "", "", nil
	}

	allIntermediates, err := m.rootIssuedIntermediateCertificates(ctx)
	if err != nil {
		return false, "", "", err
	}
	var localCerts []*cmv1.Certificate
	for i := range allIntermediates {
		if m.isLocalCertificate(&allIntermediates[i]) {
			localCerts = append(localCerts, &allIntermediates[i])
		}
	}
	if len(localCerts) == 0 {
		if err := m.setAnnotation(ctx, bundle.secret, caRotateMgmtIntermediateHandledAnnotation, rawToken); err != nil {
			return false, "", "", err
		}
		return true, "", "", nil
	}

	for _, certificate := range localCerts {
		if !cert.IsManagedByChartOrOperator(certificate) {
			return false, "", fmt.Sprintf(
				"certificate %s/%s is externally managed and must be reissued by its owner",
				certificate.Namespace,
				certificate.Name,
			), nil
		}
	}

	initialBaselines := make(map[string]string, len(localCerts))
	currentCerts := make(map[string]*x509.Certificate, len(localCerts))
	for _, certificate := range localCerts {
		issued, _, err := m.readIssuedCertificate(ctx, certificate)
		if err != nil {
			return false, "", "", err
		}
		currentCerts[certificate.Name] = issued
		initialBaselines[certificate.Name] = certificateFingerprintOrNone(issued)
	}

	triggerID := "intermediate:" + rawToken
	cp, err := m.ensureCheckpoint(ctx, bundle.secret, triggerID, initialBaselines)
	if err != nil {
		return false, "", "", err
	}

	allRotated := true
	var refreshedSigners []*x509.Certificate
	for _, certificate := range localCerts {
		issued := currentCerts[certificate.Name]
		fp := certificateFingerprintOrNone(issued)
		if issued == nil || fp == cp.Baselines[certificate.Name] || !chainsToAnyRootAt(issued, allowedRoots, now) {
			allRotated = false
			if err := m.certManager.RenewManagedCertificate(ctx, certificate.Name); err != nil {
				return false, "", fmt.Sprintf("certificate %s/%s renewal failed: %v", certificate.Namespace, certificate.Name, err), nil
			}
			continue
		}
		refreshedSigners = append(refreshedSigners, issued)
	}
	if !allRotated {
		return false, "waiting for management intermediate CA certificate to be reissued", "", nil
	}

	if m.selfManagementEnabled {
		selfCD := &kcmv1beta1.ClusterDeployment{
			ObjectMeta: metav1.ObjectMeta{Name: m.managementClusterName, Namespace: istio.IstioSystemNamespace},
		}
		if existingMCS, err := m.getClusterMCS(ctx, selfCD.Name, selfCD.Namespace); err == nil && existingMCS != nil {
			selfCD.Labels = map[string]string{labels.IstioMeshLabel: existingMCS.Spec.ClusterSelector.MatchLabels[labels.IstioMeshLabel]}
			if selfCD.Labels[labels.IstioMeshLabel] == "" {
				selfCD.Labels = nil
			}
			_ = m.propagation.TryCreate(ctx, selfCD)
		}
	}

	leavesReady, waitMsg, blocker, err := m.reconcileClusterControlPlaneLeaves(
		ctx,
		m.client,
		"management",
		refreshedSigners,
		allowedRoots,
		"",
		nil,
		now,
	)
	if err != nil || !leavesReady {
		return false, waitMsg, blocker, err
	}

	if err := m.markHandled(ctx, bundle.secret, caRotateMgmtIntermediateHandledAnnotation, rawToken, triggerID); err != nil {
		return false, "", "", err
	}
	return true, "", "", nil
}

// reconcileChildIntermediateTrigger renews one member's intermediate, waits for
// its propagation, then refreshes that cluster's control-plane leaves.
func (m *CARotationManager) reconcileChildIntermediateTrigger(
	ctx context.Context,
	cd *kcmv1beta1.ClusterDeployment,
	triggerID string,
	handledAnnotation string,
	tokenValue string,
	allowedRoots []*x509.Certificate,
	bundleHash string,
	now time.Time,
) (bool, string, string, error) {
	mcs, err := m.getOrCreateClusterMCS(ctx, cd)
	if err != nil {
		return false, "", fmt.Sprintf("cluster %s/%s: %v", cd.Namespace, cd.Name, err), nil
	}
	if strings.TrimSpace(mcs.Annotations[handledAnnotation]) == tokenValue {
		return true, "", "", nil
	}

	certName := cert.GetCertName(cd.Name, cd.Namespace)
	certificate := new(cmv1.Certificate)
	if err := m.client.Get(ctx, types.NamespacedName{Name: certName, Namespace: istio.IstioSystemNamespace}, certificate); err != nil {
		if apierrors.IsNotFound(err) {
			return false, "", fmt.Sprintf("certificate %s/%s not found for cluster %s/%s", istio.IstioSystemNamespace, certName, cd.Namespace, cd.Name), nil
		}
		return false, "", "", err
	}
	if !cert.IsManagedByChartOrOperator(certificate) {
		return false, "", fmt.Sprintf(
			"certificate %s/%s is externally managed and must be reissued by its owner",
			certificate.Namespace,
			certificate.Name,
		), nil
	}

	issued, _, err := m.readIssuedCertificate(ctx, certificate)
	if err != nil {
		return false, "", "", err
	}
	currentFP := certificateFingerprintOrNone(issued)

	cp := loadCheckpoint(mcs)
	if cp.Trigger != triggerID {
		deployed, err := m.propagation.IsDeployed(ctx, cd, bundleHash)
		if err != nil {
			return false, "", "", err
		}
		if !deployed {
			return false, fmt.Sprintf("waiting for cluster %s/%s to deploy the current root trust bundle", cd.Namespace, cd.Name), "", nil
		}
		cp, err = m.ensureCheckpoint(ctx, mcs, triggerID, map[string]string{certificate.Name: currentFP})
		if err != nil {
			return false, "", "", err
		}
	}

	if issued == nil || currentFP == cp.Baselines[certificate.Name] || !chainsToAnyRootAt(issued, allowedRoots, now) {
		if err := m.certManager.RenewManagedCertificate(ctx, certificate.Name); err != nil {
			return false, "", fmt.Sprintf("certificate %s/%s renewal failed: %v", certificate.Namespace, certificate.Name, err), nil
		}
		return false, fmt.Sprintf("waiting for cluster %s/%s intermediate CA %s to be reissued", cd.Namespace, cd.Name, certificate.Name), "", nil
	}

	if err := m.propagation.TryCreate(ctx, cd); err != nil {
		return false, "", fmt.Sprintf("cluster %s/%s: %v", cd.Namespace, cd.Name, err), nil
	}
	deployed, err := m.propagation.IsDeployed(ctx, cd, bundleHash)
	if err != nil {
		return false, "", "", err
	}
	if !deployed {
		return false, fmt.Sprintf("waiting for cluster %s/%s to deploy updated intermediate CA Secret", cd.Namespace, cd.Name), "", nil
	}

	clusterClient, err := m.clusterClientFor(ctx, cd)
	if err != nil {
		return false, "", fmt.Sprintf("cluster %s/%s is unreachable for control-plane leaf refresh: %v", cd.Namespace, cd.Name, err), nil
	}

	clusterLabel := fmt.Sprintf("cluster %s/%s", cd.Namespace, cd.Name)
	leavesReady, waitMsg, blocker, err := m.reconcileClusterControlPlaneLeaves(
		ctx,
		clusterClient,
		clusterLabel,
		[]*x509.Certificate{issued},
		allowedRoots,
		"",
		nil,
		now,
	)
	if err != nil {
		return false, "", fmt.Sprintf("%s: failed to refresh control-plane leaves: %v", clusterLabel, err), nil
	}
	if !leavesReady {
		return false, waitMsg, blocker, nil
	}

	if err := m.markHandled(ctx, mcs, handledAnnotation, tokenValue, triggerID); err != nil {
		return false, "", "", err
	}
	return true, "", "", nil
}

// reconcileManagementLeafTrigger renews management control-plane leaves and
// marks the request handled only after their signer chains are valid.
func (m *CARotationManager) reconcileManagementLeafTrigger(
	ctx context.Context,
	rawToken string,
	localSigners []*x509.Certificate,
	allowedRoots []*x509.Certificate,
	bundle *trustBundleState,
	now time.Time,
) (bool, string, string, error) {
	if strings.TrimSpace(bundle.secret.Annotations[caRotateMgmtLeafHandledAnnotation]) == rawToken {
		return true, "", "", nil
	}
	if len(localSigners) == 0 {
		if err := m.setAnnotation(ctx, bundle.secret, caRotateMgmtLeafHandledAnnotation, rawToken); err != nil {
			return false, "", "", err
		}
		return true, "", "", nil
	}

	triggerID := "leaf:" + rawToken
	ensureBaseline := func(currentLeafFP string) (string, error) {
		cp, err := m.ensureCheckpoint(ctx, bundle.secret, triggerID, map[string]string{istio.IstiodCertificateName: currentLeafFP})
		if err != nil {
			return "", err
		}
		return cp.Baselines[istio.IstiodCertificateName], nil
	}

	ready, waitMsg, blocker, err := m.reconcileClusterControlPlaneLeaves(
		ctx,
		m.client,
		"management",
		localSigners,
		allowedRoots,
		triggerID,
		ensureBaseline,
		now,
	)
	if err != nil || !ready {
		return false, waitMsg, blocker, err
	}

	if err := m.markHandled(ctx, bundle.secret, caRotateMgmtLeafHandledAnnotation, rawToken, triggerID); err != nil {
		return false, "", "", err
	}
	return true, "", "", nil
}

// reconcileChildLeafTrigger refreshes one member's control-plane leaves after
// confirming that its current CA material has been deployed.
func (m *CARotationManager) reconcileChildLeafTrigger(
	ctx context.Context,
	cd *kcmv1beta1.ClusterDeployment,
	forceTriggerID string,
	handledAnnotation string,
	tokenValue string,
	allowedRoots []*x509.Certificate,
	bundleHash string,
	now time.Time,
) (bool, string, string, error) {
	mcs, err := m.getOrCreateClusterMCS(ctx, cd)
	if err != nil {
		return false, "", fmt.Sprintf("cluster %s/%s: %v", cd.Namespace, cd.Name, err), nil
	}
	deployed, err := m.propagation.IsDeployed(ctx, cd, bundleHash)
	if err != nil {
		return false, "", "", err
	}
	if !deployed {
		return false, fmt.Sprintf("waiting for cluster %s/%s to deploy current CA Secrets", cd.Namespace, cd.Name), "", nil
	}

	caSecretName := cert.GetCASecretName(cd.Name, cd.Namespace)
	caSecret := new(corev1.Secret)
	if err := m.client.Get(ctx, types.NamespacedName{Name: caSecretName, Namespace: istio.IstioSystemNamespace}, caSecret); err != nil {
		return false, "", fmt.Sprintf("cluster %s/%s CA Secret %s/%s unavailable: %v", cd.Namespace, cd.Name, istio.IstioSystemNamespace, caSecretName, err), nil
	}
	signer, err := cert.ParseFirstCertificate(caSecret.Data[corev1.TLSCertKey])
	if err != nil {
		return false, "", fmt.Sprintf("cluster %s/%s CA Secret %s/%s has invalid tls.crt: %v", cd.Namespace, cd.Name, istio.IstioSystemNamespace, caSecretName, err), nil
	}
	if !chainsToAnyRootAt(signer, allowedRoots, now) {
		return false, fmt.Sprintf("waiting for cluster %s/%s intermediate CA to chain to a current root", cd.Namespace, cd.Name), "", nil
	}
	if strings.TrimSpace(mcs.Annotations[handledAnnotation]) == tokenValue {
		return true, "", "", nil
	}

	clusterClient, err := m.clusterClientFor(ctx, cd)
	if err != nil {
		return false, "", fmt.Sprintf("cluster %s/%s is unreachable for control-plane leaf refresh: %v", cd.Namespace, cd.Name, err), nil
	}

	var ensureBaseline func(string) (string, error)
	if forceTriggerID != "" {
		ensureBaseline = func(currentLeafFP string) (string, error) {
			cp, err := m.ensureCheckpoint(ctx, mcs, forceTriggerID, map[string]string{istio.IstiodCertificateName: currentLeafFP})
			if err != nil {
				return "", err
			}
			return cp.Baselines[istio.IstiodCertificateName], nil
		}
	}

	clusterLabel := fmt.Sprintf("cluster %s/%s", cd.Namespace, cd.Name)
	ready, waitMsg, blocker, err := m.reconcileClusterControlPlaneLeaves(
		ctx,
		clusterClient,
		clusterLabel,
		[]*x509.Certificate{signer},
		allowedRoots,
		forceTriggerID,
		ensureBaseline,
		now,
	)
	if err != nil {
		return false, "", fmt.Sprintf("%s: failed to refresh control-plane leaves: %v", clusterLabel, err), nil
	}
	if !ready {
		return false, waitMsg, blocker, nil
	}

	if err := m.markHandled(ctx, mcs, handledAnnotation, tokenValue, forceTriggerID); err != nil {
		return false, "", "", err
	}
	return true, "", "", nil
}

// reconcileClusterControlPlaneLeaves verifies the Istiod serving chain and
// coordinates certificate-manager CSR rollout for the supplied signers.
func (m *CARotationManager) reconcileClusterControlPlaneLeaves(
	ctx context.Context,
	targetClient client.Client,
	clusterLabel string,
	signers []*x509.Certificate,
	allowedRoots []*x509.Certificate,
	forceLeafTrigger string,
	ensureLeafBaseline func(currentLeafFP string) (string, error),
	now time.Time,
) (bool, string, string, error) {
	desiredCSRAnnotations := map[string]string{
		caIssuerPodHashAnnotation: signersFingerprint(signers),
	}
	if forceLeafTrigger != "" {
		desiredCSRAnnotations[caLeafRotateTokenPodAnnotation] = hash.SHA256Hex([]byte(forceLeafTrigger))
	}

	istiodCert := new(cmv1.Certificate)
	err := targetClient.Get(ctx, types.NamespacedName{
		Name:      istio.IstiodCertificateName,
		Namespace: istio.IstioSystemNamespace,
	}, istiodCert)
	istiodExists := err == nil
	if err != nil && !apierrors.IsNotFound(err) {
		return false, "", "", fmt.Errorf("failed to read %s Certificate %s: %w", clusterLabel, istio.IstiodCertificateName, err)
	}

	if istiodExists {
		leafDuration := m.leafLifetime
		if istiodCert.Spec.Duration != nil && istiodCert.Spec.Duration.Duration > 0 {
			leafDuration = istiodCert.Spec.Duration.Duration
		}

		istiodSecret := new(corev1.Secret)
		secretErr := targetClient.Get(ctx, types.NamespacedName{
			Name:      istiodCert.Spec.SecretName,
			Namespace: istiodCert.Namespace,
		}, istiodSecret)
		if secretErr != nil && !apierrors.IsNotFound(secretErr) {
			return false, "", "", fmt.Errorf("failed to read %s Secret %s/%s: %w", clusterLabel, istiodCert.Namespace, istiodCert.Spec.SecretName, secretErr)
		}

		var chain []*x509.Certificate
		currentLeafFP := missingCertificateFingerprint
		if secretErr == nil {
			chain = cert.ParseCertificates(istiodSecret.Data[corev1.TLSCertKey])
			if len(chain) > 0 {
				currentLeafFP = cert.Fingerprint(chain[0])
			}
		}

		chainValid := cert.LeafSignedBySignersAt(chain, signers, allowedRoots, now)
		needsRenewal := !chainValid

		if forceLeafTrigger != "" {
			if !cert.IsManagedByChartOrOperator(istiodCert) {
				return false, "", fmt.Sprintf(
					"%s certificate %s/%s is externally managed and must be reissued by its owner",
					clusterLabel,
					istiodCert.Namespace,
					istiodCert.Name,
				), nil
			}
			if err := cert.ValidateSignerCanIssue(signers, allowedRoots, leafDuration, now); err != nil {
				return false, "", fmt.Sprintf("%s certificate %s/%s renewal failed: %v", clusterLabel, istiodCert.Namespace, istiodCert.Name, err), nil
			}
			baselineFP, err := ensureLeafBaseline(currentLeafFP)
			if err != nil {
				return false, "", "", err
			}
			needsRenewal = !chainValid || currentLeafFP == missingCertificateFingerprint || currentLeafFP == baselineFP
		}

		if needsRenewal {
			if apierrors.IsNotFound(secretErr) && forceLeafTrigger == "" {
				return false, "", fmt.Sprintf("%s certificate %s/%s has no issued Secret yet", clusterLabel, istiodCert.Namespace, istiodCert.Name), nil
			}
			if !cert.IsManagedByChartOrOperator(istiodCert) {
				return false, "", fmt.Sprintf(
					"%s certificate %s/%s is externally managed and must be reissued by its owner",
					clusterLabel,
					istiodCert.Namespace,
					istiodCert.Name,
				), nil
			}
			if err := cert.ValidateSignerCanIssue(signers, allowedRoots, leafDuration, now); err != nil {
				return false, "", fmt.Sprintf("%s certificate %s/%s renewal failed: %v", clusterLabel, istiodCert.Namespace, istiodCert.Name, err), nil
			}
			if err := cert.SetCertificateIssuing(ctx, targetClient, istiodCert, "Reissuing Istiod TLS certificate"); err != nil {
				return false, "", fmt.Sprintf("%s certificate %s/%s renewal failed: %v", clusterLabel, istiodCert.Namespace, istiodCert.Name, err), nil
			}
			// Roll cert-manager-istio-csr in parallel with istiod certificate reissuance.
			if _, rollErr := rolloutDeploymentWithAnnotations(ctx, targetClient, isCSRDeployment, desiredCSRAnnotations); rollErr != nil {
				return false, "", "", rollErr
			}
			return false, fmt.Sprintf("waiting for %s Certificate %s/%s to be reissued", clusterLabel, istiodCert.Namespace, istiodCert.Name), "", nil
		}
	}

	csrReady, err := rolloutDeploymentWithAnnotations(ctx, targetClient, isCSRDeployment, desiredCSRAnnotations)
	if err != nil {
		return false, "", "", err
	}
	if !csrReady {
		return false, fmt.Sprintf("waiting for %s cert-manager-istio-csr rollout to complete", clusterLabel), "", nil
	}
	return true, "", "", nil
}

// reconcileExternalCAManualRotations propagates the external trust bundle and
// handles intermediate and leaf triggers without modifying external root material.
func (m *CARotationManager) reconcileExternalCAManualRotations(ctx context.Context, now time.Time) error {
	bundleSecret := new(corev1.Secret)
	err := m.client.Get(
		ctx,
		types.NamespacedName{
			Name:      istio.RootBundleSecretName,
			Namespace: istio.IstioSystemNamespace,
		},
		bundleSecret)
	if apierrors.IsNotFound(err) {
		return nil
	}

	if err != nil {
		return fmt.Errorf("failed to read Istio root trust bundle: %w", err)
	}

	bundlePEM := bundleSecret.Data[istio.RootCertPEMKey]
	roots := cert.ParseCertificates(bundlePEM)
	if len(roots) == 0 {
		return nil
	}
	bundleHash := hash.SHA256Hex(bundlePEM)
	if err := m.propagation.ReconcileRootBundle(ctx, bundleHash); err != nil {
		return fmt.Errorf("failed to reconcile root bundle propagation: %w", err)
	}

	if rootToken := pendingTrigger(bundleSecret.Annotations, CARotateRootAnnotation, CARotateRootHandledAnnotation); rootToken != "" {
		m.setRotationState(
			ctx,
			bundleSecret,
			PhaseTrustBundleRollout,
			"manual root CA rotation is not supported when rootCA.enabled is false; rotate the external root CA using your PKI workflow",
		)
		return nil
	}

	deployments, err := m.listMemberClusterDeployments(ctx)
	if err != nil {
		return err
	}

	hasClusterTrigger := false
	hasBundleTrigger := pendingTrigger(bundleSecret.Annotations, CARotateIntermediateAnnotation, CARotateIntermediateHandledAnnotation) != "" ||
		pendingTrigger(bundleSecret.Annotations, CARotateLeafAnnotation, CARotateLeafHandledAnnotation) != ""

	for i := range deployments {
		if strings.TrimSpace(deployments[i].Annotations[CARotateIntermediateAnnotation]) != "" ||
			strings.TrimSpace(deployments[i].Annotations[CARotateLeafAnnotation]) != "" {
			hasClusterTrigger = true
			break
		}
	}

	if !hasBundleTrigger && !hasClusterTrigger {
		return nil
	}

	bundle := &trustBundleState{
		secret: bundleSecret,
		roots:  roots,
		hash:   bundleHash,
	}

	clusterState, err := m.reconcileClusterPropagation(ctx, bundle.hash)
	if err != nil {
		return err
	}

	localSigners, err := m.collectCurrentLocalSigners(ctx)
	if err != nil {
		return err
	}

	state, err := m.reconcileIntermediateAndLeafTriggers(ctx, roots, bundle, clusterState, localSigners, now)
	if err != nil {
		return err
	}

	if state.active {
		m.setRotationState(ctx, bundleSecret, state.phase, formatStatusMessage(state.phase, state.message, roots))
		return nil
	}

	if bundleSecret.Annotations[CARotationPhaseAnnotation] != "" && bundleSecret.Annotations[CARotationPhaseAnnotation] != PhaseComplete {
		m.setRotationState(ctx, bundleSecret, PhaseComplete, "manual CA rotation completed")
	}
	return nil
}

// collectCurrentLocalSigners loads the currently issued management intermediate
// certificates used to validate control-plane leaves.
func (m *CARotationManager) collectCurrentLocalSigners(ctx context.Context) ([]*x509.Certificate, error) {
	intermediates, err := m.rootIssuedIntermediateCertificates(ctx)
	if err != nil {
		return nil, err
	}
	var signers []*x509.Certificate
	for i := range intermediates {
		if !m.isLocalCertificate(&intermediates[i]) {
			continue
		}
		issued, _, err := m.readIssuedCertificate(ctx, &intermediates[i])
		if err != nil {
			return nil, err
		}
		if issued != nil {
			signers = append(signers, issued)
		}
	}
	return signers, nil
}

// getClusterMCS loads a cluster's propagation resource, returning nil when absent.
func (m *CARotationManager) getClusterMCS(ctx context.Context, clusterName, clusterNamespace string) (*kcmv1beta1.MultiClusterService, error) {
	mcs := new(kcmv1beta1.MultiClusterService)
	if err := m.client.Get(ctx, types.NamespacedName{
		Name: multicluster.MultiClusterServiceName(clusterName, clusterNamespace),
	}, mcs); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return mcs, nil
}

// getOrCreateClusterMCS ensures the cluster's propagation resource exists and
// returns its persisted annotations and deployment status.
func (m *CARotationManager) getOrCreateClusterMCS(ctx context.Context, cd *kcmv1beta1.ClusterDeployment) (*kcmv1beta1.MultiClusterService, error) {
	mcs, err := m.getClusterMCS(ctx, cd.Name, cd.Namespace)
	if err != nil || mcs != nil {
		return mcs, err
	}

	if err := m.propagation.TryCreate(ctx, cd); err != nil {
		return nil, err
	}

	mcs, err = m.getClusterMCS(ctx, cd.Name, cd.Namespace)
	if err != nil {
		return nil, err
	}

	if mcs == nil {
		return nil, fmt.Errorf("MultiClusterService %q was not created", multicluster.MultiClusterServiceName(cd.Name, cd.Namespace))
	}
	return mcs, nil
}

// loadCheckpoint decodes persisted progress, returning an empty checkpoint if
// the annotation is absent or malformed.
func loadCheckpoint(obj client.Object) manualCheckpoint {
	raw := obj.GetAnnotations()[caManualCheckpointAnnotation]
	if raw == "" {
		return manualCheckpoint{}
	}

	var cp manualCheckpoint
	if err := json.Unmarshal([]byte(raw), &cp); err != nil {
		return manualCheckpoint{}
	}
	return cp
}

// ensureCheckpoint persists a trigger's initial fingerprints once so retries
// can distinguish newly issued certificates from pre-existing material.
func (m *CARotationManager) ensureCheckpoint(
	ctx context.Context,
	obj client.Object,
	triggerID string,
	baselines map[string]string,
) (manualCheckpoint, error) {
	current := obj.DeepCopyObject().(client.Object)
	if err := m.client.Get(ctx, client.ObjectKeyFromObject(obj), current); err != nil {
		return manualCheckpoint{}, err
	}

	cp := loadCheckpoint(current)
	changed := false
	if cp.Trigger != triggerID {
		cp = manualCheckpoint{
			Trigger:   triggerID,
			Baselines: make(map[string]string, len(baselines)),
		}
		changed = true
	}
	if cp.Baselines == nil && len(baselines) > 0 {
		cp.Baselines = make(map[string]string, len(baselines))
	}
	for k, v := range baselines {
		if _, exists := cp.Baselines[k]; !exists {
			cp.Baselines[k] = v
			changed = true
		}
	}
	if !changed {
		return cp, nil
	}

	encoded, err := json.Marshal(cp)
	if err != nil {
		return manualCheckpoint{}, err
	}
	base := current.DeepCopyObject().(client.Object)
	annotations := current.GetAnnotations()
	if annotations == nil {
		annotations = map[string]string{}
	}
	annotations[caManualCheckpointAnnotation] = string(encoded)
	current.SetAnnotations(annotations)
	if err := m.client.Patch(ctx, current, client.MergeFrom(base)); err != nil {
		return manualCheckpoint{}, err
	}
	obj.SetAnnotations(current.GetAnnotations())
	return cp, nil
}

// markHandled persists a completed trigger token and clears its matching
// checkpoint so the same request is not repeated after restart.
func (m *CARotationManager) markHandled(
	ctx context.Context,
	obj client.Object,
	handledAnnotation, tokenValue, clearTriggerID string,
) error {
	current := obj.DeepCopyObject().(client.Object)
	if err := m.client.Get(ctx, client.ObjectKeyFromObject(obj), current); err != nil {
		return err
	}
	base := current.DeepCopyObject().(client.Object)
	annotations := current.GetAnnotations()
	if annotations == nil {
		annotations = map[string]string{}
	}
	annotations[handledAnnotation] = tokenValue
	if clearTriggerID != "" && loadCheckpoint(current).Trigger == clearTriggerID {
		delete(annotations, caManualCheckpointAnnotation)
	}
	current.SetAnnotations(annotations)
	if err := m.client.Patch(ctx, current, client.MergeFrom(base)); err != nil {
		return err
	}
	obj.SetAnnotations(current.GetAnnotations())
	return nil
}

// setAnnotation persists a token through the same conflict-safe patch path used
// for completed rotation triggers.
func (m *CARotationManager) setAnnotation(ctx context.Context, obj client.Object, key, value string) error {
	return m.markHandled(ctx, obj, key, value, "")
}

// pendingTriggerWithTarget returns a source token unless the target resource has
// already recorded that exact token as handled.
func pendingTriggerWithTarget(sourceAnnotations, targetAnnotations map[string]string, triggerKey, handledKey string) string {
	token := strings.TrimSpace(sourceAnnotations[triggerKey])
	if token == "" || token == strings.TrimSpace(targetAnnotations[handledKey]) {
		return ""
	}
	return token
}

// certificateFingerprintOrNone gives missing certificates a stable baseline
// distinct from every parsed certificate fingerprint.
func certificateFingerprintOrNone(certificate *x509.Certificate) string {
	if certificate == nil {
		return missingCertificateFingerprint
	}
	return cert.Fingerprint(certificate)
}

// chainsToAnyRootAt reports whether an intermediate has a valid chain to any
// currently allowed root.
func chainsToAnyRootAt(intermediate *x509.Certificate, roots []*x509.Certificate, now time.Time) bool {
	for _, root := range roots {
		if cert.ChainsToRootAt(intermediate, root, now) {
			return true
		}
	}
	return false
}

// appendFeedback adds non-empty progress and blocker messages to their lists.
func appendFeedback(progress, blockers *[]string, waitMsg, blocker string) {
	if waitMsg != "" {
		*progress = append(*progress, waitMsg)
	}
	if blocker != "" {
		*blockers = append(*blockers, blocker)
	}
}

// summarizeManualState sorts progress and blocker details to produce stable,
// user-facing status text across reconciliation passes.
func summarizeManualState(phase string, progress, blockers []string) manualRotationState {
	combined := make([]string, 0, len(blockers)+len(progress))
	if len(blockers) > 0 {
		sortedBlockers := append([]string(nil), blockers...)
		sort.Strings(sortedBlockers)
		combined = append(combined, sortedBlockers...)
	}
	if len(progress) > 0 {
		sortedProgress := append([]string(nil), progress...)
		sort.Strings(sortedProgress)
		combined = append(combined, sortedProgress...)
	}
	return manualRotationState{
		active:  true,
		phase:   phase,
		message: strings.Join(combined, "; "),
	}
}
