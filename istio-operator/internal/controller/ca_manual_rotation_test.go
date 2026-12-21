package controller

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	kcmv1beta1 "github.com/K0rdent/kcm/api/v1beta1"
	cmapiutil "github.com/cert-manager/cert-manager/pkg/api/util"
	cmv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmetav1 "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	"github.com/k0rdent/istio/istio-operator/internal/controller/istio"
	"github.com/k0rdent/istio/istio-operator/internal/controller/istio/cert"
	"github.com/k0rdent/istio/istio-operator/internal/controller/istio/multicluster"
	"github.com/k0rdent/istio/istio-operator/internal/hash"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

type manualRotationChildFixture struct {
	cd         *kcmv1beta1.ClusterDeployment
	caCert     *cmv1.Certificate
	caSecret   *corev1.Secret
	k8sClient  client.Client
	istiodCert *cmv1.Certificate
	intCert    *x509.Certificate
	intKey     *ecdsa.PrivateKey
	online     bool
}

type manualRotationEnv struct {
	mgmtClient  client.Client
	now         time.Time
	rootCertObj *cmv1.Certificate
	mgmtCACert  *cmv1.Certificate
	istiodCert  *cmv1.Certificate
	root        *x509.Certificate
	rootPEM     []byte
	rootKey     *ecdsa.PrivateKey
	mgmtInt     *x509.Certificate
	mgmtIntPEM  []byte
	mgmtIntKey  *ecdsa.PrivateKey
	childA      *manualRotationChildFixture
	childB      *manualRotationChildFixture
}

type failingControlPlaneClient struct {
	client.Client
	failList bool
}

func (c *failingControlPlaneClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if !c.failList {
		if _, ok := obj.(*cmv1.Certificate); ok {
			return errors.New("simulated API failure")
		}
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

func (c *failingControlPlaneClient) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if c.failList {
		if _, ok := list.(*appsv1.DeploymentList); ok {
			return errors.New("simulated API failure")
		}
	}
	return c.Client.List(ctx, list, opts...)
}

func setupManualRotationEnv(t *testing.T) *manualRotationEnv {
	t.Helper()
	setupCARotationTestGlobals()
	now := time.Now().UTC().Truncate(time.Second)

	root, rootPEM, rootKey := testCA(t, now.Add(-2*time.Hour), now.Add(3650*24*time.Hour), nil, nil)
	mgmtInt, mgmtIntPEM, mgmtIntKey := testCA(t, now.Add(-time.Hour), now.Add(90*24*time.Hour), root, rootKey)
	mgmtLeafPEM := testLeafPEM(t, now.Add(-10*time.Minute), now.Add(50*time.Minute), mgmtInt, mgmtIntKey)

	rootCertObj := &cmv1.Certificate{
		ObjectMeta: metav1.ObjectMeta{
			Name:      istio.RootCACertificateName(),
			Namespace: istio.IstioSystemNamespace,
			Annotations: map[string]string{
				istio.HelmReleaseNameAnnotation:      istio.IstioReleaseName,
				istio.HelmReleaseNamespaceAnnotation: istio.IstioSystemNamespace,
			},
		},
		Spec: cmv1.CertificateSpec{
			IsCA:       true,
			Duration:   &metav1.Duration{Duration: 3650 * 24 * time.Hour},
			SecretName: istio.StagedRootCASecretName(),
			IssuerRef:  cmmetav1.ObjectReference{Name: istio.IstioReleaseName + "-selfsigned-issuer"},
		},
	}
	activeRootSecret := buildRootSecret(t, istio.RootCASecretName(), rootPEM, rootKey)
	stagedRootSecret := buildRootSecret(t, istio.StagedRootCASecretName(), rootPEM, rootKey)

	csrDeploy, istiodDeploy := testControlPlaneDeployments()
	rootCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: istio.RootCertConfigMapName, Namespace: istio.IstioSystemNamespace},
		Data:       map[string]string{istio.RootCertPEMKey: string(rootPEM)},
	}
	mwh, vwh := testIstioWebhooks(rootPEM)

	mgmtCACert := &cmv1.Certificate{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "istio-ca-certificate-management",
			Namespace: istio.IstioSystemNamespace,
			Annotations: map[string]string{
				istio.HelmReleaseNameAnnotation:      istio.IstioReleaseName,
				istio.HelmReleaseNamespaceAnnotation: istio.IstioSystemNamespace,
			},
		},
		Spec: cmv1.CertificateSpec{
			IsCA:       true,
			SecretName: "istio-ca-secret-management",
			IssuerRef:  cmmetav1.ObjectReference{Name: istio.RootCAIssuerName()},
		},
	}
	mgmtCASecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: mgmtCACert.Spec.SecretName, Namespace: istio.IstioSystemNamespace},
		Data:       map[string][]byte{corev1.TLSCertKey: mgmtIntPEM, istio.CACertKey: rootPEM},
	}
	istiodCert := &cmv1.Certificate{
		ObjectMeta: metav1.ObjectMeta{
			Name:      istio.IstiodCertificateName,
			Namespace: istio.IstioSystemNamespace,
			Annotations: map[string]string{
				istio.HelmReleaseNameAnnotation:      istio.IstioReleaseName,
				istio.HelmReleaseNamespaceAnnotation: istio.IstioSystemNamespace,
			},
		},
		Spec: cmv1.CertificateSpec{
			SecretName: "istiod-tls",
			Duration:   &metav1.Duration{Duration: time.Hour},
			IssuerRef:  cmmetav1.ObjectReference{Name: "istio-ca-issuer-management"},
		},
	}
	istiodSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "istiod-tls", Namespace: istio.IstioSystemNamespace},
		Data:       map[string][]byte{corev1.TLSCertKey: append(append([]byte(nil), mgmtLeafPEM...), mgmtIntPEM...)},
	}

	childA := newManualRotationChild(t, "cluster-a", now, root, rootPEM, rootKey)
	childB := newManualRotationChild(t, "cluster-b", now, root, rootPEM, rootKey)

	mgmtClient := newCARotationTestClient(
		t,
		rootCertObj, activeRootSecret, stagedRootSecret,
		csrDeploy, istiodDeploy, rootCM, mwh, vwh,
		mgmtCACert, mgmtCASecret, istiodCert, istiodSecret,
		childA.cd, childA.caCert, childA.caSecret,
		childB.cd, childB.caCert, childB.caSecret,
	)

	env := &manualRotationEnv{
		mgmtClient:  mgmtClient,
		now:         now,
		rootCertObj: rootCertObj,
		mgmtCACert:  mgmtCACert,
		istiodCert:  istiodCert,
		root:        root,
		rootPEM:     rootPEM,
		rootKey:     rootKey,
		mgmtInt:     mgmtInt,
		mgmtIntPEM:  mgmtIntPEM,
		mgmtIntKey:  mgmtIntKey,
		childA:      childA,
		childB:      childB,
	}

	// Converge initial baseline to PhaseComplete before running manual triggers.
	mgr := env.newManager()
	mustReconcile(t, mgr)
	simulateLocalControlPlaneReady(t, mgmtClient)
	mustReconcile(t, mgr)
	simulateLocalControlPlaneReady(t, mgmtClient)
	markClusterMCSDeployed(t, mgmtClient, childA.cd, true)
	markClusterMCSDeployed(t, mgmtClient, childB.cd, true)
	mustReconcile(t, mgr)
	simulateLocalControlPlaneReady(t, mgmtClient)
	mustReconcile(t, mgr)
	assertRotationPhase(t, mgmtClient, PhaseComplete)

	return env
}

func newManualRotationChild(
	t *testing.T,
	name string,
	now time.Time,
	root *x509.Certificate,
	rootPEM []byte,
	rootKey *ecdsa.PrivateKey,
) *manualRotationChildFixture {
	t.Helper()
	cd := testMemberCluster(name)
	intCert, intPEM, intKey := testCA(t, now.Add(-time.Hour), now.Add(90*24*time.Hour), root, rootKey)
	caCert, caSecret := testChildIntermediate(cd, intPEM, rootPEM)
	leafPEM := testLeafPEM(t, now.Add(-10*time.Minute), now.Add(50*time.Minute), intCert, intKey)

	csrDeploy, _ := testControlPlaneDeployments()
	markDeploymentsReadyInSlice(csrDeploy)

	istiodCert := &cmv1.Certificate{
		ObjectMeta: metav1.ObjectMeta{
			Name:      istio.IstiodCertificateName,
			Namespace: istio.IstioSystemNamespace,
			Annotations: map[string]string{
				// Member clusters install the subchart under the "k0rdent-istio" release name.
				istio.HelmReleaseNameAnnotation:      "k0rdent-istio",
				istio.HelmReleaseNamespaceAnnotation: istio.IstioSystemNamespace,
			},
		},
		Spec: cmv1.CertificateSpec{
			SecretName: "istiod-tls",
			Duration:   &metav1.Duration{Duration: time.Hour},
			IssuerRef:  cmmetav1.ObjectReference{Name: cert.GetCAIssuerName(cd.Name, cd.Namespace)},
		},
	}
	istiodSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "istiod-tls", Namespace: istio.IstioSystemNamespace},
		Data:       map[string][]byte{corev1.TLSCertKey: append(append([]byte(nil), leafPEM...), intPEM...)},
	}

	childClient := newCARotationTestClient(t, csrDeploy, istiodCert, istiodSecret)
	return &manualRotationChildFixture{
		cd:         cd,
		caCert:     caCert,
		caSecret:   caSecret,
		k8sClient:  childClient,
		istiodCert: istiodCert,
		intCert:    intCert,
		intKey:     intKey,
		online:     true,
	}
}

func (e *manualRotationEnv) newManager() *CARotationManager {
	mgr := NewCARotationManager(
		e.mgmtClient,
		cert.New(e.mgmtClient),
		multicluster.New(e.mgmtClient),
		time.Hour,
		"management",
		false,
	)
	mgr.now = func() time.Time { return e.now }
	mgr.clusterClientFor = func(_ context.Context, cd *kcmv1beta1.ClusterDeployment) (client.Client, error) {
		for _, child := range []*manualRotationChildFixture{e.childA, e.childB} {
			if child.cd.Name == cd.Name && child.cd.Namespace == cd.Namespace {
				if !child.online {
					return nil, fmt.Errorf("dial tcp: %s API server unreachable", cd.Name)
				}
				return child.k8sClient, nil
			}
		}
		return nil, fmt.Errorf("unexpected cluster %s/%s", cd.Namespace, cd.Name)
	}
	return mgr
}

func TestExpiredChainRecoveryProgressesPerTarget(t *testing.T) {
	env := setupManualRotationEnv(t)
	mgr := env.newManager()
	const token = "recovery-1"

	for _, c := range []client.Client{env.mgmtClient, env.childA.k8sClient, env.childB.k8sClient} {
		if c != env.mgmtClient {
			_, istiod := testControlPlaneDeployments()
			markDeploymentsReadyInSlice(istiod)
			if err := c.Create(t.Context(), istiod); err != nil {
				t.Fatal(err)
			}
		}
		controller := true
		workload := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "workload", Namespace: "app"}}
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
			Name: "workload-0", Namespace: "app",
			Labels: map[string]string{istioTLSModeLabel: "istio"},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1", Kind: "StatefulSet", Name: workload.Name, UID: "workload", Controller: &controller,
			}},
		}}
		if err := c.Create(t.Context(), workload); err != nil {
			t.Fatal(err)
		}
		if err := c.Create(t.Context(), pod); err != nil {
			t.Fatal(err)
		}
	}

	// Management and cluster-b still have intermediates under a different root.
	oldRoot, oldRootPEM, oldKey := testCA(t, env.now.Add(-48*time.Hour), env.now.Add(-time.Hour), nil, nil)
	oldIntermediate, oldIntermediatePEM, oldIntermediateKey := testCA(t, env.now.Add(-24*time.Hour), env.now.Add(24*time.Hour), oldRoot, oldKey)
	fulfillCertificateSecret(t, env.mgmtClient, env.mgmtCACert, oldIntermediatePEM, oldRootPEM)
	fulfillCertificateSecret(t, env.mgmtClient, env.childB.caCert, oldIntermediatePEM, oldRootPEM)
	env.childB.online = false
	markClusterMCSDeployed(t, env.mgmtClient, env.childB.cd, false)
	annotateBundleSecret(t, env.mgmtClient, CAExpiredChainRecoveryAnnotation, token)

	reconcile := func() {
		t.Helper()
		mustReconcile(t, mgr)
		markDeploymentsReadyOnClient(t, env.mgmtClient)
		markDeploymentsReadyOnClient(t, env.childA.k8sClient)
		markDeploymentsReadyOnClient(t, env.childB.k8sClient)
	}
	assertWorkloadToken := func(c client.Client, want string) {
		t.Helper()
		workload := new(appsv1.StatefulSet)
		if err := c.Get(t.Context(), types.NamespacedName{Name: "workload", Namespace: "app"}, workload); err != nil {
			t.Fatal(err)
		}
		if got := workload.Spec.Template.Annotations[caRecoveryRestartPodAnnotation]; got != want {
			t.Fatalf("workload recovery token = %q, want %q", got, want)
		}
	}

	for range 4 {
		reconcile()
	}
	assertWorkloadToken(env.childA.k8sClient, token)
	assertWorkloadToken(env.mgmtClient, "")
	assertWorkloadToken(env.childB.k8sClient, "")
	assertRotationPhase(t, env.mgmtClient, PhaseExpiredChainRecovery)
	if got := getBundleSecret(t, env.mgmtClient).Annotations[CAExpiredChainRecoveryHandledAnnotation]; got != "" {
		t.Fatalf("recovery was completed with blocked targets: %q", got)
	}
	if message := getBundleSecret(t, env.mgmtClient).Annotations[CARotationMessageAnnotation]; !strings.Contains(message, env.childB.cd.Name) {
		t.Fatalf("recovery status does not identify the blocked member: %q", message)
	}

	// Management can recover after its own chain is fixed, without waiting for cluster-b.
	fulfillCertificateSecret(t, env.mgmtClient, env.mgmtCACert, env.mgmtIntPEM, env.rootPEM)
	fulfillLeafOnClient(t, env.mgmtClient, env.istiodCert, env.now, oldIntermediate, oldIntermediateKey)
	mgr = env.newManager()
	for range 2 {
		reconcile()
	}
	assertWorkloadToken(env.mgmtClient, "")
	assertIssuingOnClient(t, env.mgmtClient, istio.IstiodCertificateName, true)
	fulfillLeafOnClient(t, env.mgmtClient, env.istiodCert, env.now, env.mgmtInt, env.mgmtIntKey)
	for range 4 {
		reconcile()
	}
	assertWorkloadToken(env.mgmtClient, token)
	assertWorkloadToken(env.childA.k8sClient, token)
	assertWorkloadToken(env.childB.k8sClient, "")
	if got := getBundleSecret(t, env.mgmtClient).Annotations[CAExpiredChainRecoveryHandledAnnotation]; got != "" {
		t.Fatalf("recovery was completed while cluster-b was offline: %q", got)
	}

	// A reachable member still must not restart before its intermediate migrates.
	env.childB.online = true
	markClusterMCSDeployed(t, env.mgmtClient, env.childB.cd, true)
	for range 2 {
		reconcile()
	}
	assertWorkloadToken(env.childB.k8sClient, "")
	assertIssuingOnClient(t, env.mgmtClient, env.childB.caCert.Name, true)

	// The returning member completes recovery and only then clears the aggregate trigger.
	fulfillCertificateSecret(t, env.mgmtClient, env.childB.caCert, env.childB.caSecret.Data[corev1.TLSCertKey], env.rootPEM)
	reconcile()
	markClusterMCSDeployed(t, env.mgmtClient, env.childB.cd, true)
	for range 5 {
		reconcile()
	}
	assertWorkloadToken(env.childB.k8sClient, token)
	if got := getBundleSecret(t, env.mgmtClient).Annotations[CAExpiredChainRecoveryHandledAnnotation]; got != token {
		t.Fatalf("recovery handled token = %q, want %q", got, token)
	}
	assertRotationPhase(t, env.mgmtClient, PhaseComplete)
}

func TestChildLeafRecoveryRequiresCurrentSignerWithoutIstiodCertificate(t *testing.T) {
	env := setupManualRotationEnv(t)
	mgr := env.newManager()
	oldRoot, oldRootPEM, oldKey := testCA(t, env.now.Add(-48*time.Hour), env.now.Add(-time.Hour), nil, nil)
	_, oldIntermediatePEM, _ := testCA(t, env.now.Add(-24*time.Hour), env.now.Add(24*time.Hour), oldRoot, oldKey)
	fulfillCertificateSecret(t, env.mgmtClient, env.childA.caCert, oldIntermediatePEM, oldRootPEM)
	if err := mgr.propagation.TryCreate(t.Context(), env.childA.cd); err != nil {
		t.Fatal(err)
	}
	markClusterMCSDeployed(t, env.mgmtClient, env.childA.cd, true)
	if err := env.childA.k8sClient.Delete(t.Context(), env.childA.istiodCert); err != nil {
		t.Fatal(err)
	}

	bundle := getBundleSecret(t, env.mgmtClient)
	done, wait, _, err := mgr.reconcileChildLeafTrigger(
		t.Context(), env.childA.cd, "", caRecoveryLeavesHandledAnnotation, "recovery",
		[]*x509.Certificate{env.root}, hash.SHA256Hex(bundle.Data[istio.RootCertPEMKey]), env.now,
	)
	if err != nil {
		t.Fatal(err)
	}
	if done || !strings.Contains(wait, "intermediate CA") {
		t.Fatalf("expected to wait for a current signer, got done=%v wait=%q", done, wait)
	}
	if got := getClusterMCSForTest(t, env.mgmtClient, env.childA.cd).Annotations[caRecoveryLeavesHandledAnnotation]; got != "" {
		t.Fatalf("recorded leaf recovery with an expired signer: %q", got)
	}
}

func TestExpiredChainRecoveryRemainsPendingForManualWorkloadRestart(t *testing.T) {
	env := setupManualRotationEnv(t)
	mgr := env.newManager()
	const token = "recovery-manual"
	controller := true
	workload := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Name: "manual", Namespace: "app"},
		Spec:       appsv1.StatefulSetSpec{UpdateStrategy: appsv1.StatefulSetUpdateStrategy{Type: appsv1.OnDeleteStatefulSetStrategyType}},
	}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Name: "manual-0", Namespace: "app",
		Labels: map[string]string{istioTLSModeLabel: "istio"},
		OwnerReferences: []metav1.OwnerReference{{
			APIVersion: "apps/v1", Kind: "StatefulSet", Name: workload.Name, UID: "manual", Controller: &controller,
		}},
	}}
	for _, obj := range []client.Object{workload, pod} {
		if err := env.mgmtClient.Create(t.Context(), obj); err != nil {
			t.Fatal(err)
		}
	}
	for _, child := range []*manualRotationChildFixture{env.childA, env.childB} {
		mcs := getClusterMCSForTest(t, env.mgmtClient, child.cd)
		mcs.Annotations[caRecoveryLeavesHandledAnnotation] = token
		mcs.Annotations[caRecoveryWorkloadsHandledAnnotation] = token
		if err := env.mgmtClient.Update(t.Context(), mcs); err != nil {
			t.Fatal(err)
		}
	}
	annotateBundleSecret(t, env.mgmtClient, CAExpiredChainRecoveryAnnotation, token)
	for range 3 {
		mustReconcile(t, mgr)
		markDeploymentsReadyOnClient(t, env.mgmtClient)
	}
	bundle := getBundleSecret(t, env.mgmtClient)
	assertRotationPhase(t, env.mgmtClient, PhaseExpiredChainRecovery)
	if bundle.Annotations[caRecoveryWorkloadsHandledAnnotation] != "" || bundle.Annotations[CAExpiredChainRecoveryHandledAnnotation] != "" {
		t.Fatal("recovery was marked handled before the OnDelete pod restarted")
	}
	if message := bundle.Annotations[CARotationMessageAnnotation]; !strings.Contains(message, "manual-0") || !strings.Contains(message, "manually restart") {
		t.Fatalf("missing actionable pod restart blocker: %q", message)
	}

	currentPod := new(corev1.Pod)
	if err := env.mgmtClient.Get(t.Context(), client.ObjectKeyFromObject(pod), currentPod); err != nil {
		t.Fatal(err)
	}
	currentPod.Annotations = map[string]string{caRecoveryRestartPodAnnotation: token}
	if err := env.mgmtClient.Update(t.Context(), currentPod); err != nil {
		t.Fatal(err)
	}
	mustReconcile(t, mgr)
	bundle = getBundleSecret(t, env.mgmtClient)
	if bundle.Annotations[caRecoveryWorkloadsHandledAnnotation] != token || bundle.Annotations[CAExpiredChainRecoveryHandledAnnotation] != token {
		t.Fatal("recovery was not completed after the pod picked up the updated template")
	}
}

func TestChildControlPlaneErrorsDoNotBlockLeafRotation(t *testing.T) {
	for _, failList := range []bool{false, true} {
		t.Run(fmt.Sprintf("failList=%t", failList), func(t *testing.T) {
			env := setupManualRotationEnv(t)
			original := env.childA.k8sClient
			env.childA.k8sClient = &failingControlPlaneClient{Client: original, failList: failList}
			mgr := env.newManager()
			const token = "all:leaf-api-error"
			annotateBundleSecret(t, env.mgmtClient, CARotateLeafAnnotation, token)

			mustReconcile(t, mgr)
			assertIssuingOnClient(t, env.childB.k8sClient, istio.IstiodCertificateName, true)
			assertRotationPhase(t, env.mgmtClient, PhaseLeafRotation)
			bundle := getBundleSecret(t, env.mgmtClient)
			if message := bundle.Annotations[CARotationMessageAnnotation]; !strings.Contains(message, "cluster kcm-system/cluster-a") || !strings.Contains(message, "simulated API failure") {
				t.Fatalf("missing child API blocker: %q", message)
			}
			if bundle.Annotations[CARotateLeafHandledAnnotation] == token {
				t.Fatal("leaf rotation completed while cluster-a was blocked")
			}

			fulfillLeafOnClient(t, env.mgmtClient, env.istiodCert, env.now, env.mgmtInt, env.mgmtIntKey)
			fulfillLeafOnClient(t, env.childB.k8sClient, env.childB.istiodCert, env.now, env.childB.intCert, env.childB.intKey)
			markDeploymentsReadyOnClient(t, env.mgmtClient)
			markDeploymentsReadyOnClient(t, env.childB.k8sClient)
			env.childA.k8sClient = original
			mustReconcile(t, mgr)
			assertIssuingOnClient(t, original, istio.IstiodCertificateName, true)
			fulfillLeafOnClient(t, original, env.childA.istiodCert, env.now, env.childA.intCert, env.childA.intKey)
			markDeploymentsReadyOnClient(t, original)
			mustReconcile(t, mgr)
			if got := getBundleSecret(t, env.mgmtClient).Annotations[CARotateLeafHandledAnnotation]; got != token {
				t.Fatalf("leaf rotation handled token = %q, want %q", got, token)
			}
		})
	}
}

func TestChildControlPlaneErrorsDoNotBlockIntermediateRotation(t *testing.T) {
	for _, failList := range []bool{false, true} {
		t.Run(fmt.Sprintf("failList=%t", failList), func(t *testing.T) {
			env := setupManualRotationEnv(t)
			mgr := env.newManager()
			const token = "all:intermediate-api-error"
			annotateBundleSecret(t, env.mgmtClient, CARotateIntermediateAnnotation, token)
			mustReconcile(t, mgr)

			newMgmt, newMgmtPEM, newMgmtKey := testCA(t, env.now, env.now.Add(90*24*time.Hour), env.root, env.rootKey)
			fulfillCertificateSecret(t, env.mgmtClient, env.mgmtCACert, newMgmtPEM, env.rootPEM)
			for _, child := range []*manualRotationChildFixture{env.childA, env.childB} {
				newInt, newIntPEM, newIntKey := testCA(t, env.now, env.now.Add(90*24*time.Hour), env.root, env.rootKey)
				fulfillCertificateSecret(t, env.mgmtClient, child.caCert, newIntPEM, env.rootPEM)
				child.intCert, child.intKey = newInt, newIntKey
			}
			mustReconcile(t, mgr)
			markClusterMCSDeployed(t, env.mgmtClient, env.childA.cd, true)
			markClusterMCSDeployed(t, env.mgmtClient, env.childB.cd, true)
			fulfillLeafOnClient(t, env.mgmtClient, env.istiodCert, env.now, newMgmt, newMgmtKey)
			markDeploymentsReadyOnClient(t, env.mgmtClient)

			original := env.childA.k8sClient
			env.childA.k8sClient = &failingControlPlaneClient{Client: original, failList: failList}
			mustReconcile(t, mgr)
			assertIssuingOnClient(t, env.childB.k8sClient, istio.IstiodCertificateName, true)
			assertRotationPhase(t, env.mgmtClient, PhaseIntermediateReissuance)
			bundle := getBundleSecret(t, env.mgmtClient)
			if message := bundle.Annotations[CARotationMessageAnnotation]; !strings.Contains(message, "cluster kcm-system/cluster-a") || !strings.Contains(message, "simulated API failure") {
				t.Fatalf("missing child API blocker: %q", message)
			}
			if bundle.Annotations[CARotateIntermediateHandledAnnotation] == token {
				t.Fatal("intermediate rotation completed while cluster-a was blocked")
			}

			fulfillLeafOnClient(t, env.childB.k8sClient, env.childB.istiodCert, env.now, env.childB.intCert, env.childB.intKey)
			markDeploymentsReadyOnClient(t, env.childB.k8sClient)
			env.childA.k8sClient = original
			mustReconcile(t, mgr)
			assertIssuingOnClient(t, original, istio.IstiodCertificateName, true)
			fulfillLeafOnClient(t, original, env.childA.istiodCert, env.now, env.childA.intCert, env.childA.intKey)
			markDeploymentsReadyOnClient(t, original)
			mustReconcile(t, mgr)
			if got := getBundleSecret(t, env.mgmtClient).Annotations[CARotateIntermediateHandledAnnotation]; got != token {
				t.Fatalf("intermediate rotation handled token = %q, want %q", got, token)
			}
		})
	}
}

func TestChildControlPlaneErrorDoesNotBlockExpiredRecovery(t *testing.T) {
	env := setupManualRotationEnv(t)
	original := env.childA.k8sClient
	env.childA.k8sClient = &failingControlPlaneClient{Client: original}
	for _, c := range []client.Client{original, env.childB.k8sClient} {
		_, istiod := testControlPlaneDeployments()
		markDeploymentsReadyInSlice(istiod)
		if err := c.Create(t.Context(), istiod); err != nil {
			t.Fatal(err)
		}
	}
	mgr := env.newManager()
	const token = "recovery-api-error"
	annotateBundleSecret(t, env.mgmtClient, CAExpiredChainRecoveryAnnotation, token)
	for range 4 {
		mustReconcile(t, mgr)
		markDeploymentsReadyOnClient(t, env.mgmtClient)
		markDeploymentsReadyOnClient(t, env.childB.k8sClient)
	}
	assertRotationPhase(t, env.mgmtClient, PhaseExpiredChainRecovery)
	bundle := getBundleSecret(t, env.mgmtClient)
	if message := bundle.Annotations[CARotationMessageAnnotation]; !strings.Contains(message, "cluster kcm-system/cluster-a") || !strings.Contains(message, "simulated API failure") {
		t.Fatalf("missing child API blocker: %q", message)
	}
	if bundle.Annotations[CAExpiredChainRecoveryHandledAnnotation] == token {
		t.Fatal("recovery completed while cluster-a was blocked")
	}
	if got := getClusterMCSForTest(t, env.mgmtClient, env.childB.cd).Annotations[caRecoveryWorkloadsHandledAnnotation]; got != token {
		t.Fatalf("healthy cluster recovery token = %q, want %q", got, token)
	}
	env.childA.k8sClient = original
	for range 4 {
		mustReconcile(t, mgr)
		markDeploymentsReadyOnClient(t, original)
	}
	if got := getBundleSecret(t, env.mgmtClient).Annotations[CAExpiredChainRecoveryHandledAnnotation]; got != token {
		t.Fatalf("recovery handled token = %q, want %q", got, token)
	}
}

func TestChildControlPlaneErrorDoesNotBlockRootLeafRefresh(t *testing.T) {
	env := setupManualRotationEnv(t)
	original := env.childA.k8sClient
	env.childA.k8sClient = &failingControlPlaneClient{Client: original}
	mgr := env.newManager()
	secret := getBundleSecret(t, env.mgmtClient)
	bundle := &trustBundleState{secret: secret, hash: hash.SHA256Hex(secret.Data[istio.RootCertPEMKey])}
	clusters, err := mgr.reconcileClusterPropagation(t.Context(), bundle.hash)
	if err != nil {
		t.Fatal(err)
	}
	const token = "root-api-error"
	for range 2 {
		state, err := mgr.completeManualRootChildLeaves(t.Context(), token, env.root, bundle, clusters, env.now)
		if err != nil {
			t.Fatal(err)
		}
		if !state.active || !strings.Contains(state.message, "cluster kcm-system/cluster-a") || !strings.Contains(state.message, "simulated API failure") {
			t.Fatalf("missing child API blocker: %+v", state)
		}
		markDeploymentsReadyOnClient(t, env.childB.k8sClient)
	}
	if got := getClusterMCSForTest(t, env.mgmtClient, env.childB.cd).Annotations[caRotateBundleRootHandledAnnotation]; got != token {
		t.Fatalf("healthy child root leaf token = %q, want %q", got, token)
	}
	env.childA.k8sClient = original
	for range 2 {
		if _, err := mgr.completeManualRootChildLeaves(t.Context(), token, env.root, bundle, clusters, env.now); err != nil {
			t.Fatal(err)
		}
		markDeploymentsReadyOnClient(t, original)
	}
	state, err := mgr.completeManualRootChildLeaves(t.Context(), token, env.root, bundle, clusters, env.now)
	if err != nil || state.active {
		t.Fatalf("expected root leaf refresh to finish after reconnection: state=%+v err=%v", state, err)
	}
}

func TestManagementControlPlaneErrorIsReturned(t *testing.T) {
	t.Run("leaf", func(t *testing.T) {
		env := setupManualRotationEnv(t)
		mgr := env.newManager()
		mgr.client = &failingControlPlaneClient{Client: env.mgmtClient}
		bundle := &trustBundleState{secret: getBundleSecret(t, env.mgmtClient)}
		_, _, _, err := mgr.reconcileManagementLeafTrigger(t.Context(), "management:error", []*x509.Certificate{env.mgmtInt}, []*x509.Certificate{env.root}, bundle, env.now)
		if err == nil || !strings.Contains(err.Error(), "simulated API failure") {
			t.Fatalf("management API error was not returned: %v", err)
		}
	})
	t.Run("intermediate", func(t *testing.T) {
		env := setupManualRotationEnv(t)
		mgr := env.newManager()
		bundle := &trustBundleState{secret: getBundleSecret(t, env.mgmtClient)}
		roots := []*x509.Certificate{env.root}
		if _, _, _, err := mgr.reconcileManagementIntermediateTrigger(t.Context(), "management:error", roots, bundle, env.now); err != nil {
			t.Fatal(err)
		}
		_, newIntPEM, _ := testCA(t, env.now, env.now.Add(90*24*time.Hour), env.root, env.rootKey)
		fulfillCertificateSecret(t, env.mgmtClient, env.mgmtCACert, newIntPEM, env.rootPEM)
		mgr.client = &failingControlPlaneClient{Client: env.mgmtClient}
		_, _, _, err := mgr.reconcileManagementIntermediateTrigger(t.Context(), "management:error", roots, bundle, env.now)
		if err == nil || !strings.Contains(err.Error(), "simulated API failure") {
			t.Fatalf("management API error was not returned: %v", err)
		}
	})
}

func TestManualLeafRotations(t *testing.T) {
	env := setupManualRotationEnv(t)
	mgr := env.newManager()
	snap := captureFingerprints(t, env)

	// 1. Child ClusterDeployment leaf rotation rotates ONLY cluster-a's control-plane leaves.
	annotateClusterDeployment(t, env.mgmtClient, env.childA.cd, CARotateLeafAnnotation, "2026-12-04T10:00:00Z")
	mustReconcile(t, mgr)
	assertRotationPhase(t, env.mgmtClient, PhaseLeafRotation)
	assertIssuingOnClient(t, env.childA.k8sClient, istio.IstiodCertificateName, true)
	assertIssuingOnClient(t, env.mgmtClient, istio.IstiodCertificateName, false)
	assertIssuingOnClient(t, env.childB.k8sClient, istio.IstiodCertificateName, false)

	// Restart operator mid-leaf-rotation: must not double-issue or touch other clusters.
	mgr = env.newManager()
	mustReconcile(t, mgr)

	fulfillLeafOnClient(t, env.childA.k8sClient, env.childA.istiodCert, env.now, env.childA.intCert, env.childA.intKey)
	markDeploymentsReadyOnClient(t, env.childA.k8sClient)
	mustReconcile(t, mgr)
	assertRotationPhase(t, env.mgmtClient, PhaseComplete)

	afterChildLeaf := captureFingerprints(t, env)
	if afterChildLeaf.childALeaf == snap.childALeaf {
		t.Fatal("expected cluster-a leaf certificate to rotate")
	}
	if afterChildLeaf.root != snap.root ||
		afterChildLeaf.mgmtInt != snap.mgmtInt ||
		afterChildLeaf.mgmtLeaf != snap.mgmtLeaf ||
		afterChildLeaf.childAInt != snap.childAInt ||
		afterChildLeaf.childBInt != snap.childBInt ||
		afterChildLeaf.childBLeaf != snap.childBLeaf {
		t.Fatal("child leaf trigger rotated untargeted CA or sibling cluster certificates")
	}
	mcsA := getClusterMCSForTest(t, env.mgmtClient, env.childA.cd)
	if got := mcsA.Annotations[CARotateLeafHandledAnnotation]; got != "2026-12-04T10:00:00Z" {
		t.Fatalf("expected handled token on cluster-a MCS, got %q", got)
	}
	assertClusterDeploymentNotAnnotatedWithHandled(t, env.mgmtClient, env.childA.cd)

	// Restart operator after completion: must not repeat handled trigger.
	mgr = env.newManager()
	mustReconcile(t, mgr)
	assertIssuingOnClient(t, env.childA.k8sClient, istio.IstiodCertificateName, false)
	snap = afterChildLeaf

	// 2. Management-scoped leaf rotation on Secret/k0rdent-istio-root-bundle rotates ONLY management leaves.
	annotateBundleSecret(t, env.mgmtClient, CARotateLeafAnnotation, "management:2026-12-04T10:05:00Z")
	mustReconcile(t, mgr)
	assertRotationPhase(t, env.mgmtClient, PhaseLeafRotation)
	assertIssuingOnClient(t, env.mgmtClient, istio.IstiodCertificateName, true)
	assertIssuingOnClient(t, env.childA.k8sClient, istio.IstiodCertificateName, false)

	fulfillLeafOnClient(t, env.mgmtClient, env.istiodCert, env.now, env.mgmtInt, env.mgmtIntKey)
	markDeploymentsReadyOnClient(t, env.mgmtClient)
	mustReconcile(t, mgr)
	assertRotationPhase(t, env.mgmtClient, PhaseComplete)

	afterMgmtLeaf := captureFingerprints(t, env)
	if afterMgmtLeaf.mgmtLeaf == snap.mgmtLeaf {
		t.Fatal("expected management leaf certificate to rotate")
	}
	if afterMgmtLeaf.root != snap.root ||
		afterMgmtLeaf.mgmtInt != snap.mgmtInt ||
		afterMgmtLeaf.childAInt != snap.childAInt ||
		afterMgmtLeaf.childALeaf != snap.childALeaf ||
		afterMgmtLeaf.childBLeaf != snap.childBLeaf {
		t.Fatal("management leaf trigger rotated untargeted certificates")
	}
	if got := getBundleSecret(t, env.mgmtClient).Annotations[CARotateLeafHandledAnnotation]; got != "management:2026-12-04T10:05:00Z" {
		t.Fatalf("unexpected bundle leaf handled token %q", got)
	}
	snap = afterMgmtLeaf

	// 3. Mesh-wide "all:<token>" leaf rotation rotates management + all member leaves without rotating any CAs.
	annotateBundleSecret(t, env.mgmtClient, CARotateLeafAnnotation, "all:2026-12-04T10:08:00Z")
	mustReconcile(t, mgr)
	fulfillLeafOnClient(t, env.mgmtClient, env.istiodCert, env.now, env.mgmtInt, env.mgmtIntKey)
	fulfillLeafOnClient(t, env.childA.k8sClient, env.childA.istiodCert, env.now, env.childA.intCert, env.childA.intKey)
	fulfillLeafOnClient(t, env.childB.k8sClient, env.childB.istiodCert, env.now, env.childB.intCert, env.childB.intKey)
	markDeploymentsReadyOnClient(t, env.mgmtClient)
	markDeploymentsReadyOnClient(t, env.childA.k8sClient)
	markDeploymentsReadyOnClient(t, env.childB.k8sClient)
	mustReconcile(t, mgr)
	assertRotationPhase(t, env.mgmtClient, PhaseComplete)

	afterAllLeaves := captureFingerprints(t, env)
	if afterAllLeaves.mgmtLeaf == snap.mgmtLeaf || afterAllLeaves.childALeaf == snap.childALeaf || afterAllLeaves.childBLeaf == snap.childBLeaf {
		t.Fatal("expected management and all member leaf certificates to rotate")
	}
	if afterAllLeaves.root != snap.root || afterAllLeaves.mgmtInt != snap.mgmtInt || afterAllLeaves.childAInt != snap.childAInt || afterAllLeaves.childBInt != snap.childBInt {
		t.Fatal("leaf rotation must not rotate root or intermediate CAs")
	}
}

func TestManualIntermediateRotations(t *testing.T) {
	env := setupManualRotationEnv(t)
	mgr := env.newManager()
	snap := captureFingerprints(t, env)

	// 1. Child ClusterDeployment intermediate rotation rotates cluster-a intermediate + cluster-a leaves only.
	annotateClusterDeployment(t, env.mgmtClient, env.childA.cd, CARotateIntermediateAnnotation, "2026-12-04T10:10:00Z")
	mustReconcile(t, mgr)
	assertRotationPhase(t, env.mgmtClient, PhaseIntermediateReissuance)
	assertIssuingOnClient(t, env.mgmtClient, env.childA.caCert.Name, true)
	assertIssuingOnClient(t, env.mgmtClient, env.mgmtCACert.Name, false)
	assertIssuingOnClient(t, env.mgmtClient, env.childB.caCert.Name, false)

	newChildAInt, newChildAIntPEM, newChildAIntKey := testCA(t, env.now, env.now.Add(90*24*time.Hour), env.root, env.rootKey)
	fulfillCertificateSecret(t, env.mgmtClient, env.childA.caCert, newChildAIntPEM, env.rootPEM)
	env.childA.intCert = newChildAInt
	env.childA.intKey = newChildAIntKey

	// Restart operator after intermediate issuance, before MCS deployment & leaf refresh: must NOT reissue intermediate again!
	mgr = env.newManager()
	mustReconcile(t, mgr)
	assertIssuingOnClient(t, env.mgmtClient, env.childA.caCert.Name, false)

	markClusterMCSDeployed(t, env.mgmtClient, env.childA.cd, true)
	mustReconcile(t, mgr)
	assertIssuingOnClient(t, env.childA.k8sClient, istio.IstiodCertificateName, true)

	fulfillLeafOnClient(t, env.childA.k8sClient, env.childA.istiodCert, env.now, env.childA.intCert, env.childA.intKey)
	markDeploymentsReadyOnClient(t, env.childA.k8sClient)
	mustReconcile(t, mgr)
	assertRotationPhase(t, env.mgmtClient, PhaseComplete)

	afterChildInt := captureFingerprints(t, env)
	if afterChildInt.childAInt == snap.childAInt || afterChildInt.childALeaf == snap.childALeaf {
		t.Fatal("expected cluster-a intermediate and downstream leaf to rotate")
	}
	if afterChildInt.root != snap.root ||
		afterChildInt.mgmtInt != snap.mgmtInt ||
		afterChildInt.mgmtLeaf != snap.mgmtLeaf ||
		afterChildInt.childBInt != snap.childBInt ||
		afterChildInt.childBLeaf != snap.childBLeaf {
		t.Fatal("child intermediate trigger rotated higher tier or other clusters")
	}
	mcsA := getClusterMCSForTest(t, env.mgmtClient, env.childA.cd)
	if got := mcsA.Annotations[CARotateIntermediateHandledAnnotation]; got != "2026-12-04T10:10:00Z" {
		t.Fatalf("expected intermediate handled token on cluster-a MCS, got %q", got)
	}
	snap = afterChildInt

	// 2. Management-scoped intermediate rotation rotates management intermediate + management leaves only.
	annotateBundleSecret(t, env.mgmtClient, CARotateIntermediateAnnotation, "management:2026-12-04T10:15:00Z")
	mustReconcile(t, mgr)
	assertIssuingOnClient(t, env.mgmtClient, env.mgmtCACert.Name, true)
	assertIssuingOnClient(t, env.mgmtClient, env.childA.caCert.Name, false)

	mgmtIntOnly, mgmtIntOnlyPEM, mgmtIntOnlyKey := testCA(t, env.now, env.now.Add(90*24*time.Hour), env.root, env.rootKey)
	fulfillCertificateSecret(t, env.mgmtClient, env.mgmtCACert, mgmtIntOnlyPEM, env.rootPEM)
	env.mgmtInt, env.mgmtIntPEM, env.mgmtIntKey = mgmtIntOnly, mgmtIntOnlyPEM, mgmtIntOnlyKey
	mustReconcile(t, mgr)
	fulfillLeafOnClient(t, env.mgmtClient, env.istiodCert, env.now, env.mgmtInt, env.mgmtIntKey)
	markDeploymentsReadyOnClient(t, env.mgmtClient)
	mustReconcile(t, mgr)
	assertRotationPhase(t, env.mgmtClient, PhaseComplete)

	afterMgmtInt := captureFingerprints(t, env)
	if afterMgmtInt.mgmtInt == snap.mgmtInt || afterMgmtInt.mgmtLeaf == snap.mgmtLeaf {
		t.Fatal("expected management intermediate and management leaf to rotate")
	}
	if afterMgmtInt.root != snap.root || afterMgmtInt.childAInt != snap.childAInt || afterMgmtInt.childALeaf != snap.childALeaf {
		t.Fatal("management intermediate trigger rotated root or child cluster certificates")
	}
	snap = afterMgmtInt

	// 3. Mesh-wide "all:<token>" intermediate rotation with cluster-b offline across an operator restart.
	env.childB.online = false
	annotateBundleSecret(t, env.mgmtClient, CARotateIntermediateAnnotation, "all:2026-12-04T10:20:00Z")
	mustReconcile(t, mgr)

	newMgmtInt, newMgmtIntPEM, newMgmtIntKey := testCA(t, env.now, env.now.Add(90*24*time.Hour), env.root, env.rootKey)
	newChildAInt2, newChildAInt2PEM, newChildAInt2Key := testCA(t, env.now, env.now.Add(90*24*time.Hour), env.root, env.rootKey)
	newChildBInt2, newChildBInt2PEM, newChildBInt2Key := testCA(t, env.now, env.now.Add(90*24*time.Hour), env.root, env.rootKey)
	fulfillCertificateSecret(t, env.mgmtClient, env.mgmtCACert, newMgmtIntPEM, env.rootPEM)
	fulfillCertificateSecret(t, env.mgmtClient, env.childA.caCert, newChildAInt2PEM, env.rootPEM)
	fulfillCertificateSecret(t, env.mgmtClient, env.childB.caCert, newChildBInt2PEM, env.rootPEM)
	env.mgmtInt, env.mgmtIntPEM, env.mgmtIntKey = newMgmtInt, newMgmtIntPEM, newMgmtIntKey
	env.childA.intCert, env.childA.intKey = newChildAInt2, newChildAInt2Key
	env.childB.intCert, env.childB.intKey = newChildBInt2, newChildBInt2Key

	mustReconcile(t, mgr)
	markClusterMCSDeployed(t, env.mgmtClient, env.childA.cd, true)
	markClusterMCSDeployed(t, env.mgmtClient, env.childB.cd, true)

	fulfillLeafOnClient(t, env.mgmtClient, env.istiodCert, env.now, env.mgmtInt, env.mgmtIntKey)
	markDeploymentsReadyOnClient(t, env.mgmtClient)
	mustReconcile(t, mgr)
	fulfillLeafOnClient(t, env.childA.k8sClient, env.childA.istiodCert, env.now, env.childA.intCert, env.childA.intKey)
	markDeploymentsReadyOnClient(t, env.childA.k8sClient)
	mustReconcile(t, mgr)

	if got := getBundleSecret(t, env.mgmtClient).Annotations[CARotateIntermediateHandledAnnotation]; got == "all:2026-12-04T10:20:00Z" {
		t.Fatal("expected bundle intermediate trigger to remain pending while cluster-b is unreachable")
	}

	// Restart operator while cluster-b is still offline: management and cluster-a must NOT be rotated again!
	midSnap := captureFingerprints(t, env)
	mgr = env.newManager()
	mustReconcile(t, mgr)
	assertIssuingOnClient(t, env.mgmtClient, env.mgmtCACert.Name, false)
	assertIssuingOnClient(t, env.mgmtClient, env.childA.caCert.Name, false)
	assertIssuingOnClient(t, env.mgmtClient, env.childB.caCert.Name, false)

	env.childB.online = true
	mustReconcile(t, mgr)
	fulfillLeafOnClient(t, env.childB.k8sClient, env.childB.istiodCert, env.now, env.childB.intCert, env.childB.intKey)
	markDeploymentsReadyOnClient(t, env.childB.k8sClient)
	mustReconcile(t, mgr)
	assertRotationPhase(t, env.mgmtClient, PhaseComplete)

	afterAllInt := captureFingerprints(t, env)
	if afterAllInt.root != snap.root {
		t.Fatal("intermediate rotation must not rotate the root CA")
	}
	if afterAllInt.mgmtInt != midSnap.mgmtInt || afterAllInt.childAInt != midSnap.childAInt {
		t.Fatal("operator restart repeated already-completed management or cluster-a rotation")
	}
	if afterAllInt.childBLeaf == snap.childBLeaf {
		t.Fatal("expected cluster-b leaf to rotate once cluster-b returned online")
	}
	if got := getBundleSecret(t, env.mgmtClient).Annotations[CARotateIntermediateHandledAnnotation]; got != "all:2026-12-04T10:20:00Z" {
		t.Fatalf("expected bundle intermediate handled token, got %q", got)
	}
}

func TestManualRootRotation(t *testing.T) {
	env := setupManualRotationEnv(t)
	mgr := env.newManager()
	snap := captureFingerprints(t, env)

	annotateBundleSecret(t, env.mgmtClient, CARotateRootAnnotation, "2026-12-04T11:00:00Z")
	mustReconcile(t, mgr)
	assertIssuingOnClient(t, env.mgmtClient, env.rootCertObj.Name, true)

	root2, root2PEM, root2Key := testCA(t, env.now, env.now.Add(3650*24*time.Hour), nil, nil)
	staged := buildRootSecret(t, istio.StagedRootCASecretName(), root2PEM, root2Key)
	if err := env.mgmtClient.Update(t.Context(), staged); err != nil {
		t.Fatal(err)
	}
	clearIssuingCondition(t, env.mgmtClient, env.rootCertObj.Name)

	// Restart operator mid-root-rollover: must NOT request another root renewal!
	mgr = env.newManager()
	mustReconcile(t, mgr)
	assertIssuingOnClient(t, env.mgmtClient, env.rootCertObj.Name, false)
	simulateLocalControlPlaneReady(t, env.mgmtClient)
	mustReconcile(t, mgr)
	simulateLocalControlPlaneReady(t, env.mgmtClient)
	mustReconcile(t, mgr)
	assertRotationPhase(t, env.mgmtClient, PhaseRootActivation)

	markClusterMCSDeployed(t, env.mgmtClient, env.childA.cd, true)
	markClusterMCSDeployed(t, env.mgmtClient, env.childB.cd, true)
	mustReconcile(t, mgr)

	mgmtIntR2, mgmtIntR2PEM, mgmtIntR2Key := testCA(t, env.now, env.now.Add(90*24*time.Hour), root2, root2Key)
	childAIntR2, childAIntR2PEM, childAIntR2Key := testCA(t, env.now, env.now.Add(90*24*time.Hour), root2, root2Key)
	childBIntR2, childBIntR2PEM, childBIntR2Key := testCA(t, env.now, env.now.Add(90*24*time.Hour), root2, root2Key)
	fulfillCertificateSecret(t, env.mgmtClient, env.mgmtCACert, mgmtIntR2PEM, root2PEM)
	fulfillCertificateSecret(t, env.mgmtClient, env.childA.caCert, childAIntR2PEM, root2PEM)
	fulfillCertificateSecret(t, env.mgmtClient, env.childB.caCert, childBIntR2PEM, root2PEM)

	mustReconcile(t, mgr)
	fulfillLeafOnClient(t, env.mgmtClient, env.istiodCert, env.now, mgmtIntR2, mgmtIntR2Key)
	markDeploymentsReadyOnClient(t, env.mgmtClient)
	markClusterMCSDeployed(t, env.mgmtClient, env.childA.cd, true)
	markClusterMCSDeployed(t, env.mgmtClient, env.childB.cd, true)

	mustReconcile(t, mgr)
	fulfillLeafOnClient(t, env.childA.k8sClient, env.childA.istiodCert, env.now, childAIntR2, childAIntR2Key)
	fulfillLeafOnClient(t, env.childB.k8sClient, env.childB.istiodCert, env.now, childBIntR2, childBIntR2Key)
	markDeploymentsReadyOnClient(t, env.childA.k8sClient)
	markDeploymentsReadyOnClient(t, env.childB.k8sClient)

	mustReconcile(t, mgr)
	if got := getBundleSecret(t, env.mgmtClient).Annotations[CARotateRootHandledAnnotation]; got != "2026-12-04T11:00:00Z" {
		t.Fatalf("expected manual root handled annotation to be recorded, got %q", got)
	}
	assertRotationPhase(t, env.mgmtClient, PhaseLeafDrain)

	afterRoot := captureFingerprints(t, env)
	if afterRoot.root == snap.root ||
		afterRoot.mgmtInt == snap.mgmtInt ||
		afterRoot.mgmtLeaf == snap.mgmtLeaf ||
		afterRoot.childAInt == snap.childAInt ||
		afterRoot.childALeaf == snap.childALeaf ||
		afterRoot.childBInt == snap.childBInt ||
		afterRoot.childBLeaf == snap.childBLeaf {
		t.Fatal("expected root, all intermediates, and all control-plane leaves to rotate during manual root rotation")
	}

	// Restart operator after root trigger handled: must not re-trigger root renewal.
	mgr = env.newManager()
	mustReconcile(t, mgr)
	assertIssuingOnClient(t, env.mgmtClient, env.rootCertObj.Name, false)
}

func TestManualRotationValidationAndExternalOwnership(t *testing.T) {
	env := setupManualRotationEnv(t)
	mgr := env.newManager()

	// Invalid scope on Secret/k0rdent-istio-root-bundle produces an actionable blocker without rotating anything.
	annotateBundleSecret(t, env.mgmtClient, CARotateIntermediateAnnotation, "bogus-scope:1")
	mustReconcile(t, mgr)
	bundle := getBundleSecret(t, env.mgmtClient)
	if !strings.Contains(bundle.Annotations[CARotationMessageAnnotation], `expected "all:<token>" or "management:<token>"`) {
		t.Fatalf("expected actionable scope error, got %q", bundle.Annotations[CARotationMessageAnnotation])
	}
	assertIssuingOnClient(t, env.mgmtClient, env.mgmtCACert.Name, false)

	// Clear invalid trigger, mark child-a istiod Certificate as externally managed, and trigger child leaf rotation.
	annotateBundleSecret(t, env.mgmtClient, CARotateIntermediateAnnotation, "")
	externalIstiod := new(cmv1.Certificate)
	if err := env.childA.k8sClient.Get(t.Context(), types.NamespacedName{Name: istio.IstiodCertificateName, Namespace: istio.IstioSystemNamespace}, externalIstiod); err != nil {
		t.Fatal(err)
	}
	externalIstiod.Annotations = nil
	externalIstiod.Labels = nil
	if err := env.childA.k8sClient.Update(t.Context(), externalIstiod); err != nil {
		t.Fatal(err)
	}

	annotateClusterDeployment(t, env.mgmtClient, env.childA.cd, CARotateLeafAnnotation, "ext-1")
	mustReconcile(t, mgr)
	assertIssuingOnClient(t, env.childA.k8sClient, istio.IstiodCertificateName, false)
	bundle = getBundleSecret(t, env.mgmtClient)
	if !strings.Contains(bundle.Annotations[CARotationMessageAnnotation], "externally managed") {
		t.Fatalf("expected external ownership blocker, got %q", bundle.Annotations[CARotationMessageAnnotation])
	}

	// When rootCA.enabled=false, manual root rotation is rejected without touching Certificate/<release>-root.
	externalCAMgr := env.newManager().WithRootCAManaged(false)
	annotateBundleSecret(t, env.mgmtClient, CARotateRootAnnotation, "ext-root-1")
	mustReconcile(t, externalCAMgr)
	assertIssuingOnClient(t, env.mgmtClient, env.rootCertObj.Name, false)
	bundle = getBundleSecret(t, env.mgmtClient)
	if !strings.Contains(bundle.Annotations[CARotationMessageAnnotation], "rootCA.enabled is false") {
		t.Fatalf("expected external root CA diagnostic, got %q", bundle.Annotations[CARotationMessageAnnotation])
	}
}

type hierarchyFingerprints struct {
	root       string
	mgmtInt    string
	mgmtLeaf   string
	childAInt  string
	childALeaf string
	childBInt  string
	childBLeaf string
}

func captureFingerprints(t *testing.T, env *manualRotationEnv) hierarchyFingerprints {
	t.Helper()
	return hierarchyFingerprints{
		root:       secretFirstCertFP(t, env.mgmtClient, istio.RootCASecretName()),
		mgmtInt:    secretFirstCertFP(t, env.mgmtClient, env.mgmtCACert.Spec.SecretName),
		mgmtLeaf:   secretFirstCertFP(t, env.mgmtClient, env.istiodCert.Spec.SecretName),
		childAInt:  secretFirstCertFP(t, env.mgmtClient, env.childA.caCert.Spec.SecretName),
		childALeaf: secretFirstCertFP(t, env.childA.k8sClient, env.childA.istiodCert.Spec.SecretName),
		childBInt:  secretFirstCertFP(t, env.mgmtClient, env.childB.caCert.Spec.SecretName),
		childBLeaf: secretFirstCertFP(t, env.childB.k8sClient, env.childB.istiodCert.Spec.SecretName),
	}
}

func secretFirstCertFP(t *testing.T, c client.Client, secretName string) string {
	t.Helper()
	secret := new(corev1.Secret)
	if err := c.Get(t.Context(), types.NamespacedName{Name: secretName, Namespace: istio.IstioSystemNamespace}, secret); err != nil {
		t.Fatal(err)
	}
	parsed, err := cert.ParseFirstCertificate(secret.Data[corev1.TLSCertKey])
	if err != nil {
		t.Fatal(err)
	}
	return cert.Fingerprint(parsed)
}

func annotateBundleSecret(t *testing.T, c client.Client, key, value string) {
	t.Helper()
	bundle := getBundleSecret(t, c)
	if bundle.Annotations == nil {
		bundle.Annotations = map[string]string{}
	}
	if value == "" {
		delete(bundle.Annotations, key)
	} else {
		bundle.Annotations[key] = value
	}
	if err := c.Update(t.Context(), bundle); err != nil {
		t.Fatal(err)
	}
}

func annotateClusterDeployment(t *testing.T, c client.Client, cd *kcmv1beta1.ClusterDeployment, key, value string) {
	t.Helper()
	current := new(kcmv1beta1.ClusterDeployment)
	if err := c.Get(t.Context(), client.ObjectKeyFromObject(cd), current); err != nil {
		t.Fatal(err)
	}
	if current.Annotations == nil {
		current.Annotations = map[string]string{}
	}
	current.Annotations[key] = value
	if err := c.Update(t.Context(), current); err != nil {
		t.Fatal(err)
	}
}

func getClusterMCSForTest(t *testing.T, c client.Client, cd *kcmv1beta1.ClusterDeployment) *kcmv1beta1.MultiClusterService {
	t.Helper()
	mcs := new(kcmv1beta1.MultiClusterService)
	if err := c.Get(t.Context(), types.NamespacedName{Name: multicluster.MultiClusterServiceName(cd.Name, cd.Namespace)}, mcs); err != nil {
		t.Fatal(err)
	}
	return mcs
}

func assertClusterDeploymentNotAnnotatedWithHandled(t *testing.T, c client.Client, cd *kcmv1beta1.ClusterDeployment) {
	t.Helper()
	current := new(kcmv1beta1.ClusterDeployment)
	if err := c.Get(t.Context(), client.ObjectKeyFromObject(cd), current); err != nil {
		t.Fatal(err)
	}
	for k := range current.Annotations {
		if strings.HasSuffix(k, "-handled") || k == caManualCheckpointAnnotation {
			t.Fatalf("ClusterDeployment must not be mutated with operator tracking annotation %q", k)
		}
	}
}

func assertIssuingOnClient(t *testing.T, c client.Client, certName string, expected bool) {
	t.Helper()
	certificate := new(cmv1.Certificate)
	if err := c.Get(t.Context(), types.NamespacedName{Name: certName, Namespace: istio.IstioSystemNamespace}, certificate); err != nil {
		t.Fatal(err)
	}
	got := cmapiutil.CertificateHasCondition(certificate, cmv1.CertificateCondition{
		Type:   cmv1.CertificateConditionIssuing,
		Status: cmmetav1.ConditionTrue,
	})
	if got != expected {
		t.Fatalf("certificate %q Issuing condition = %v, want %v", certName, got, expected)
	}
}

func clearIssuingCondition(t *testing.T, c client.Client, certName string) {
	t.Helper()
	certificate := new(cmv1.Certificate)
	if err := c.Get(t.Context(), types.NamespacedName{Name: certName, Namespace: istio.IstioSystemNamespace}, certificate); err != nil {
		t.Fatal(err)
	}
	certificate.Status.Conditions = nil
	if err := c.Status().Update(t.Context(), certificate); err != nil {
		t.Fatal(err)
	}
}

func fulfillLeafOnClient(
	t *testing.T,
	c client.Client,
	istiodCert *cmv1.Certificate,
	now time.Time,
	signer *x509.Certificate,
	signerKey *ecdsa.PrivateKey,
) {
	t.Helper()
	leafPEM := testLeafPEM(t, now.Add(-time.Minute), now.Add(59*time.Minute), signer, signerKey)
	signerPEM, err := cert.EncodeSingleCertificatePEM(signer)
	if err != nil {
		t.Fatal(err)
	}
	fulfillCertificateSecret(t, c, istiodCert, append(leafPEM, signerPEM...), nil)
}

func markDeploymentsReadyInSlice(deployments ...*appsv1.Deployment) {
	for _, d := range deployments {
		d.Status.ObservedGeneration = d.Generation
		d.Status.Replicas = 1
		d.Status.UpdatedReplicas = 1
		d.Status.AvailableReplicas = 1
	}
}

func markDeploymentsReadyOnClient(t *testing.T, c client.Client) {
	t.Helper()
	var deployments appsv1.DeploymentList
	if err := c.List(t.Context(), &deployments, client.InNamespace(istio.IstioSystemNamespace)); err != nil {
		t.Fatal(err)
	}
	for i := range deployments.Items {
		d := &deployments.Items[i]
		markDeploymentsReadyInSlice(d)
		if err := c.Status().Update(t.Context(), d); err != nil {
			t.Fatal(err)
		}
	}
}
