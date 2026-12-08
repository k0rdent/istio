package controller

import (
	"context"
	"crypto/x509"
	"fmt"
	"sort"
	"strings"
	"time"

	kcmv1beta1 "github.com/K0rdent/kcm/api/v1beta1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	// CAExpiredChainRecoveryAnnotation is set on Secret/k0rdent-istio-root-bundle when
	// bootstrap found intermediates signed by an expired root; the value is the recovery token.
	CAExpiredChainRecoveryAnnotation = "k0rdent.mirantis.com/istio-ca-expired-chain-recovery"
	// CAExpiredChainRecoveryHandledAnnotation records the completed recovery token.
	CAExpiredChainRecoveryHandledAnnotation = "k0rdent.mirantis.com/istio-ca-expired-chain-recovery-handled"

	// Per-target completion markers on the bundle Secret (management) and per-cluster MultiClusterService.
	caRecoveryLeavesHandledAnnotation    = "k0rdent.mirantis.com/istio-ca-expired-chain-recovery-leaves-handled"
	caRecoveryWorkloadsHandledAnnotation = "k0rdent.mirantis.com/istio-ca-expired-chain-recovery-workloads-handled"

	// Pod template annotation used to restart Istiod and sidecar-injected workloads.
	caRecoveryRestartPodAnnotation = "k0rdent.mirantis.com/ca-expired-chain-recovery"

	// Label added by the Istio sidecar injector to every injected pod.
	istioTLSModeLabel = "security.istio.io/tlsMode"

	// PhaseExpiredChainRecovery is reported while control planes and workloads are moved off an expired chain.
	PhaseExpiredChainRecovery = "expired-chain-recovery"
)

// +kubebuilder:rbac:groups="",resources=pods,verbs=list
// +kubebuilder:rbac:groups=apps,resources=replicasets,verbs=get
// +kubebuilder:rbac:groups=apps,resources=statefulsets;daemonsets,verbs=get;patch

// reconcileExpiredChainRecovery recovers each target after its own certificates
// have migrated. Proxies that only trust the expired root cannot fetch new trust
// on their own, so it restarts Istiod and injected workloads once per cluster.
func (m *CARotationManager) reconcileExpiredChainRecovery(
	ctx context.Context,
	targetRoot *x509.Certificate,
	bundle *trustBundleState,
	clusterState *clusterPropagationState,
	migration *certificateMigrationState,
	now time.Time,
) (manualRotationState, error) {
	token := pendingTrigger(bundle.secret.Annotations, CAExpiredChainRecoveryAnnotation, CAExpiredChainRecoveryHandledAnnotation)
	if token == "" {
		return manualRotationState{}, nil
	}
	var progress []string
	blockers := make([]string, 0, len(migration.blockers)+len(clusterState.blockers))
	blockers = append(blockers, migration.blockers...)
	blockers = append(blockers, clusterState.blockers...)
	allDone := migration.allMigrated && len(blockers) == 0

	if migration.localReady {
		done, waitMsg, blocker := m.recoverManagementWorkloads(ctx, bundle, token)
		appendFeedback(&progress, &blockers, waitMsg, blocker)
		if !done {
			allDone = false
		}
	} else {
		progress = append(progress, "waiting for management certificates to migrate before expired-chain recovery")
		allDone = false
	}

	allowedRoots := []*x509.Certificate{targetRoot}
	for i := range clusterState.deployments {
		cd := &clusterState.deployments[i]
		if !migration.memberReady[clusterKey(cd.Namespace, cd.Name)] {
			progress = append(progress, fmt.Sprintf("waiting for cluster %s/%s certificates and CA propagation before expired-chain recovery", cd.Namespace, cd.Name))
			allDone = false
			continue
		}
		leavesDone, leafWait, leafBlocker, err := m.reconcileChildLeafTrigger(
			ctx,
			cd,
			"",
			caRecoveryLeavesHandledAnnotation,
			token,
			allowedRoots,
			bundle.hash,
			now,
		)
		if err != nil {
			return manualRotationState{}, err
		}
		appendFeedback(&progress, &blockers, leafWait, leafBlocker)
		if !leavesDone {
			allDone = false
			continue
		}

		done, waitMsg, blocker := m.recoverClusterWorkloads(ctx, cd, token)
		appendFeedback(&progress, &blockers, waitMsg, blocker)
		if !done {
			allDone = false
		}
	}

	if !allDone {
		if !migration.allMigrated && len(progress) == 0 && len(blockers) == 0 {
			progress = append(progress, "waiting for all certificates to migrate before completing expired-chain recovery")
		}
		return summarizeManualState(PhaseExpiredChainRecovery, progress, blockers), nil
	}

	if err := m.markHandled(ctx, bundle.secret, CAExpiredChainRecoveryHandledAnnotation, token, ""); err != nil {
		return manualRotationState{}, err
	}
	return manualRotationState{}, nil
}

// recoverManagementWorkloads restarts management Istiod and injected workloads once per recovery token.
func (m *CARotationManager) recoverManagementWorkloads(ctx context.Context, bundle *trustBundleState, token string) (bool, string, string) {
	if bundle.secret.Annotations[caRecoveryWorkloadsHandledAnnotation] == token {
		return true, "", ""
	}

	workloadClient := m.workloadClient
	if workloadClient == nil {
		workloadClient = m.client
	}

	done, waitMsg, blocker := restartClusterAfterRecovery(ctx, m.client, workloadClient, "management cluster", token)
	if !done {
		return false, waitMsg, blocker
	}

	if err := m.setAnnotation(ctx, bundle.secret, caRecoveryWorkloadsHandledAnnotation, token); err != nil {
		return false, "", fmt.Sprintf("management cluster: failed to record recovery progress: %v", err)
	}
	return true, "", ""
}

// recoverClusterWorkloads restarts a member's Istiod and injected workloads once per recovery token.
func (m *CARotationManager) recoverClusterWorkloads(ctx context.Context, cd *kcmv1beta1.ClusterDeployment, token string) (bool, string, string) {
	label := fmt.Sprintf("cluster %s/%s", cd.Namespace, cd.Name)
	mcs, err := m.getOrCreateClusterMCS(ctx, cd)
	if err != nil {
		return false, "", fmt.Sprintf("%s: %v", label, err)
	}

	if mcs.Annotations[caRecoveryWorkloadsHandledAnnotation] == token {
		return true, "", ""
	}

	clusterClient, err := m.clusterClientFor(ctx, cd)
	if err != nil {
		return false, "", fmt.Sprintf("%s is unreachable for expired-chain recovery: %v", label, err)
	}

	done, waitMsg, blocker := restartClusterAfterRecovery(ctx, clusterClient, clusterClient, label, token)
	if !done {
		return false, waitMsg, blocker
	}

	if err := m.setAnnotation(ctx, mcs, caRecoveryWorkloadsHandledAnnotation, token); err != nil {
		return false, "", fmt.Sprintf("%s: failed to record recovery progress: %v", label, err)
	}
	return true, "", ""
}

// restartClusterAfterRecovery restarts Istiod so it reloads its serving
// certificate and trust, then requests rolling restarts of injected workloads.
func restartClusterAfterRecovery(
	ctx context.Context,
	controlPlaneClient, workloadClient client.Client,
	label, token string,
) (bool, string, string) {
	ready, err := rolloutDeploymentWithAnnotations(ctx, controlPlaneClient, isIstiodDeployment, map[string]string{
		caRecoveryRestartPodAnnotation: token,
	})
	if err != nil {
		return false, "", fmt.Sprintf("%s: %v", label, err)
	}
	if !ready {
		return false, fmt.Sprintf("waiting for %s Istiod restart after expired-chain recovery", label), ""
	}

	if err := restartInjectedWorkloads(ctx, workloadClient, token); err != nil {
		return false, "", fmt.Sprintf("%s: failed to restart sidecar-injected workloads: %v", label, err)
	}
	return true, "", ""
}

// restartInjectedWorkloads patches the pod template of every Deployment,
// StatefulSet, and DaemonSet owning a sidecar-injected pod. For strategies that
// can leave pods on an old template, it waits until those pods have the token.
func restartInjectedWorkloads(ctx context.Context, k8sClient client.Client, token string) error {
	pods := new(corev1.PodList)
	if err := k8sClient.List(ctx, pods, client.HasLabels{istioTLSModeLabel}); err != nil {
		return fmt.Errorf("failed to list sidecar-injected pods: %w", err)
	}

	seen := make(map[string]bool)
	var pendingPods []string
	for i := range pods.Items {
		pod := &pods.Items[i]
		owner := metav1.GetControllerOf(pod)
		if owner == nil {
			continue
		}

		kind, name := owner.Kind, owner.Name
		if kind == "ReplicaSet" {
			replicaSet := new(appsv1.ReplicaSet)
			if err := k8sClient.Get(ctx, types.NamespacedName{Name: name, Namespace: pod.Namespace}, replicaSet); err != nil {
				if apierrors.IsNotFound(err) {
					continue
				}
				return fmt.Errorf("failed to read ReplicaSet %s/%s: %w", pod.Namespace, name, err)
			}
			rsOwner := metav1.GetControllerOf(replicaSet)
			if rsOwner == nil || rsOwner.Kind != "Deployment" {
				continue
			}
			kind, name = rsOwner.Kind, rsOwner.Name
		}

		var workload client.Object
		switch kind {
		case "Deployment":
			workload = new(appsv1.Deployment)
		case "StatefulSet":
			workload = new(appsv1.StatefulSet)
		case "DaemonSet":
			workload = new(appsv1.DaemonSet)
		default:
			continue
		}

		key := kind + "/" + pod.Namespace + "/" + name
		checkPods, done := seen[key]
		if !done {
			var err error
			checkPods, err = restartWorkload(ctx, k8sClient, workload, pod.Namespace, name, token)
			if err != nil {
				return err
			}
			seen[key] = checkPods
		}
		if checkPods && pod.Annotations[caRecoveryRestartPodAnnotation] != token {
			pendingPods = append(pendingPods, fmt.Sprintf("%s pod %s/%s", key, pod.Namespace, pod.Name))
		}
	}
	if len(pendingPods) > 0 {
		sort.Strings(pendingPods)
		return fmt.Errorf("injected pods have not picked up the recovery token with OnDelete or partitioned updates: %s; wait for rollout or manually restart the listed pods", strings.Join(pendingPods, ", "))
	}
	return nil
}

// restartWorkload returns whether its update strategy requires checking individual pods.
func restartWorkload(ctx context.Context, k8sClient client.Client, workload client.Object, namespace, name, token string) (bool, error) {
	if err := k8sClient.Get(ctx, types.NamespacedName{Name: name, Namespace: namespace}, workload); err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("failed to read workload %s/%s: %w", namespace, name, err)
	}

	var template *corev1.PodTemplateSpec
	checkPods := false
	switch typed := workload.(type) {
	case *appsv1.Deployment:
		template = &typed.Spec.Template
	case *appsv1.StatefulSet:
		template = &typed.Spec.Template
		strategy := typed.Spec.UpdateStrategy
		checkPods = strategy.Type == appsv1.OnDeleteStatefulSetStrategyType ||
			(strategy.RollingUpdate != nil && strategy.RollingUpdate.Partition != nil && *strategy.RollingUpdate.Partition > 0)
	case *appsv1.DaemonSet:
		template = &typed.Spec.Template
		checkPods = typed.Spec.UpdateStrategy.Type == appsv1.OnDeleteDaemonSetStrategyType
	default:
		return false, nil
	}
	if template.Annotations[caRecoveryRestartPodAnnotation] == token {
		return checkPods, nil
	}

	base := workload.DeepCopyObject().(client.Object)
	if template.Annotations == nil {
		template.Annotations = map[string]string{}
	}
	template.Annotations[caRecoveryRestartPodAnnotation] = token
	if err := k8sClient.Patch(ctx, workload, client.MergeFrom(base)); err != nil {
		return false, fmt.Errorf("failed to restart workload %s/%s: %w", namespace, name, err)
	}
	return checkPods, nil
}
