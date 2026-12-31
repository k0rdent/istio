package controller

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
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
	"github.com/k0rdent/istio/istio-operator/internal/controller/record"
	"github.com/k0rdent/istio/istio-operator/internal/labels"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	k8sscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

const (
	testIstioSystemNamespace = "istio-system"
	testIstioReleaseName     = "test-istio"
	pemCertificateType       = "CERTIFICATE"
)

func TestEnsureTrustBundlePreservesPreviousRootAndDeterministicOrder(t *testing.T) {
	setupCARotationTestGlobals()

	now := time.Now()
	oldRoot, oldRootPEM, oldRootKey := testCA(t, now.Add(-time.Hour), now.Add(24*time.Hour), nil, nil)
	currentRoot, currentRootPEM, _ := testCA(t, now.Add(-time.Hour), now.Add(365*24*time.Hour), nil, nil)
	_, oldIntermediatePEM, _ := testCA(t, now.Add(-time.Minute), now.Add(12*time.Hour), oldRoot, oldRootKey)

	rootSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: istio.RootCASecretName(), Namespace: istio.IstioSystemNamespace},
		Data:       map[string][]byte{corev1.TLSCertKey: currentRootPEM},
	}
	oldIntermediateSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "member-ca", Namespace: istio.IstioSystemNamespace},
		Data: map[string][]byte{
			corev1.TLSCertKey: oldIntermediatePEM,
			istio.CACertKey:   oldRootPEM,
		},
	}
	oldIntermediateCert := &cmv1.Certificate{
		ObjectMeta: metav1.ObjectMeta{Name: "member-ca-certificate", Namespace: istio.IstioSystemNamespace},
		Spec: cmv1.CertificateSpec{
			IsCA:       true,
			SecretName: oldIntermediateSecret.Name,
			IssuerRef:  cmmetav1.ObjectReference{Name: istio.RootCAIssuerName()},
		},
	}

	k8sClient := newCARotationTestClient(t, rootSecret, oldIntermediateSecret, oldIntermediateCert)
	manager := NewCARotationManager(k8sClient, cert.New(k8sClient), multicluster.New(k8sClient), time.Hour, "management", false)

	bundle1, err := manager.ensureTrustBundle(t.Context(), currentRoot, currentRoot, nil, now)
	if err != nil {
		t.Fatalf("first trust bundle reconciliation failed: %v", err)
	}
	if !cert.ContainsAllRoots(bundle1.roots, []*x509.Certificate{oldRoot, currentRoot}) {
		t.Fatal("initial bundle did not include both the existing and current roots")
	}

	newRoot, _, _ := testCA(t, now.Add(-time.Minute), now.Add(10*365*24*time.Hour), nil, nil)
	stagedBundle, err := manager.ensureTrustBundle(t.Context(), currentRoot, currentRoot, newRoot, now)
	if err != nil {
		t.Fatalf("trust bundle reconciliation for staged root failed: %v", err)
	}
	if !cert.ContainsAllRoots(stagedBundle.roots, []*x509.Certificate{oldRoot, currentRoot, newRoot}) {
		t.Fatal("staged root bundle discarded an existing trust anchor")
	}
	if bytes.Contains(stagedBundle.secret.Data[istio.RootCertPEMKey], []byte("PRIVATE KEY")) {
		t.Fatal("public trust bundle contains private key material")
	}

	// Activating newRoot (making it currentRoot and activeRoot) must NOT flip PEM order or hash.
	activatedBundle, err := manager.ensureTrustBundle(t.Context(), newRoot, newRoot, newRoot, now)
	if err != nil {
		t.Fatalf("post-activation bundle reconciliation failed: %v", err)
	}
	if activatedBundle.hash != stagedBundle.hash {
		t.Fatalf("bundle hash changed across root activation (%s != %s), causing redundant restarts", activatedBundle.hash, stagedBundle.hash)
	}
}

func TestBootstrapReportsDegradedHierarchyWhenPriorRootExpired(t *testing.T) {
	setupCARotationTestGlobals()
	now := time.Now()

	expiredRoot, expiredRootPEM, expiredRootKey := testCA(t, now.Add(-48*time.Hour), now.Add(-time.Hour), nil, nil)
	_, intermediatePEM, _ := testCA(t, now.Add(-24*time.Hour), now.Add(24*time.Hour), expiredRoot, expiredRootKey)
	newRoot, _, _ := testCA(t, now.Add(-time.Hour), now.Add(365*24*time.Hour), nil, nil)

	legacySecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "test-istio-kcm-system-child-a-ca", Namespace: istio.IstioSystemNamespace},
		Data: map[string][]byte{
			corev1.TLSCertKey: intermediatePEM,
			istio.CACertKey:   expiredRootPEM,
		},
	}
	k8sClient := newCARotationTestClient(t, legacySecret)
	manager := NewCARotationManager(k8sClient, cert.New(k8sClient), multicluster.New(k8sClient), time.Hour, "management", false).
		WithExpiredChainRecovery(false)

	_, err := manager.ensureTrustBundle(t.Context(), newRoot, nil, newRoot, now)
	if err == nil || !strings.Contains(err.Error(), "degraded CA hierarchy") {
		t.Fatalf("expected degraded CA hierarchy error for expired ancestor root, got %v", err)
	}
}

func TestBootstrapRecoversExpiredChainWithNewRootOnly(t *testing.T) {
	setupCARotationTestGlobals()
	now := time.Now()

	expiredRoot, expiredRootPEM, expiredRootKey := testCA(t, now.Add(-48*time.Hour), now.Add(-time.Hour), nil, nil)
	_, intermediatePEM, _ := testCA(t, now.Add(-24*time.Hour), now.Add(24*time.Hour), expiredRoot, expiredRootKey)
	newRoot, _, _ := testCA(t, now.Add(-time.Hour), now.Add(365*24*time.Hour), nil, nil)

	legacySecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "test-istio-kcm-system-child-a-ca", Namespace: istio.IstioSystemNamespace},
		Data: map[string][]byte{
			corev1.TLSCertKey: intermediatePEM,
			istio.CACertKey:   expiredRootPEM,
		},
	}
	k8sClient := newCARotationTestClient(t, legacySecret)
	manager := NewCARotationManager(k8sClient, cert.New(k8sClient), multicluster.New(k8sClient), time.Hour, "management", false)

	bundle, err := manager.ensureTrustBundle(t.Context(), newRoot, nil, newRoot, now)
	if err != nil {
		t.Fatalf("expected automatic expired-chain recovery, got %v", err)
	}
	if !cert.SameRootSet(bundle.roots, []*x509.Certificate{newRoot}) {
		t.Fatal("recovery bundle must contain only the valid replacement root")
	}
	if pendingTrigger(bundle.secret.Annotations, CAExpiredChainRecoveryAnnotation, CAExpiredChainRecoveryHandledAnnotation) == "" {
		t.Fatal("recovery bundle is not marked for expired-chain recovery")
	}
}

func TestBootstrapStillRejectsUnknownSignerWithRecoveryEnabled(t *testing.T) {
	setupCARotationTestGlobals()
	now := time.Now()

	lostRoot, _, lostRootKey := testCA(t, now.Add(-48*time.Hour), now.Add(48*time.Hour), nil, nil)
	_, intermediatePEM, _ := testCA(t, now.Add(-24*time.Hour), now.Add(24*time.Hour), lostRoot, lostRootKey)
	newRoot, _, _ := testCA(t, now.Add(-time.Hour), now.Add(365*24*time.Hour), nil, nil)

	legacySecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "test-istio-kcm-system-child-a-ca", Namespace: istio.IstioSystemNamespace},
		Data:       map[string][]byte{corev1.TLSCertKey: intermediatePEM},
	}
	k8sClient := newCARotationTestClient(t, legacySecret)
	manager := NewCARotationManager(k8sClient, cert.New(k8sClient), multicluster.New(k8sClient), time.Hour, "management", false)

	_, err := manager.ensureTrustBundle(t.Context(), newRoot, nil, newRoot, now)
	if err == nil || !strings.Contains(err.Error(), "unable to recover a root CA") {
		t.Fatalf("expected unknown-signer error to remain manual, got %v", err)
	}
}

func TestExistingBundleReportsDegradedHierarchyWhenRootExpired(t *testing.T) {
	setupCARotationTestGlobals()
	now := time.Now().UTC().Truncate(time.Second)

	expiredRoot, expiredRootPEM, expiredRootKey := testCA(t, now.Add(-48*time.Hour), now.Add(-time.Hour), nil, nil)
	_, intermediatePEM, _ := testCA(t, now.Add(-24*time.Hour), now.Add(24*time.Hour), expiredRoot, expiredRootKey)
	newRoot, _, _ := testCA(t, now.Add(-time.Hour), now.Add(365*24*time.Hour), nil, nil)

	bundleSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      istio.RootBundleSecretName,
			Namespace: istio.IstioSystemNamespace,
			Labels:    map[string]string{labels.ManagedByLabel: labels.ManagedByIstioOperator},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{
			istio.RootCertPEMKey: expiredRootPEM,
			istio.CACertKey:      expiredRootPEM,
		},
	}
	intermediateSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "istio-ca-secret-management", Namespace: istio.IstioSystemNamespace},
		Data: map[string][]byte{
			corev1.TLSCertKey: intermediatePEM,
			istio.CACertKey:   expiredRootPEM,
		},
	}
	k8sClient := newCARotationTestClient(t, bundleSecret, intermediateSecret)
	manager := NewCARotationManager(k8sClient, cert.New(k8sClient), multicluster.New(k8sClient), time.Hour, "management", false).
		WithExpiredChainRecovery(false)

	_, err := manager.ensureTrustBundle(t.Context(), newRoot, expiredRoot, newRoot, now)
	if err == nil || !strings.Contains(err.Error(), "degraded CA hierarchy") {
		t.Fatalf("expected degraded CA hierarchy error for expired root with existing bundle, got %v", err)
	}

	gotBundle := getBundleSecret(t, k8sClient)
	if !bytes.Equal(gotBundle.Data[istio.RootCertPEMKey], expiredRootPEM) {
		t.Fatal("existing bundle was modified despite recoverExpiredChain=false")
	}
}

func TestExistingBundleRecoversExpiredChainAndPreservesPendingToken(t *testing.T) {
	setupCARotationTestGlobals()
	now := time.Now().UTC().Truncate(time.Second)

	expiredRoot, expiredRootPEM, _ := testCA(t, now.Add(-48*time.Hour), now.Add(-time.Hour), nil, nil)
	newRoot, _, _ := testCA(t, now.Add(-time.Hour), now.Add(365*24*time.Hour), nil, nil)

	bundleSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      istio.RootBundleSecretName,
			Namespace: istio.IstioSystemNamespace,
			Labels:    map[string]string{labels.ManagedByLabel: labels.ManagedByIstioOperator},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{
			istio.RootCertPEMKey: expiredRootPEM,
			istio.CACertKey:      expiredRootPEM,
		},
	}
	k8sClient := newCARotationTestClient(t, bundleSecret)
	manager := NewCARotationManager(k8sClient, cert.New(k8sClient), multicluster.New(k8sClient), time.Hour, "management", false)

	bundle1, err := manager.ensureTrustBundle(t.Context(), newRoot, expiredRoot, newRoot, now)
	if err != nil {
		t.Fatalf("expected automatic expired-chain recovery for existing bundle, got %v", err)
	}
	if !cert.SameRootSet(bundle1.roots, []*x509.Certificate{newRoot}) {
		t.Fatal("recovery bundle must contain only the valid replacement root")
	}
	token := pendingTrigger(bundle1.secret.Annotations, CAExpiredChainRecoveryAnnotation, CAExpiredChainRecoveryHandledAnnotation)
	if token == "" {
		t.Fatal("existing bundle was not marked for expired-chain recovery")
	}

	// A subsequent reconcile before activateStagedRoot replaces activeRoot must preserve the pending token.
	bundle2, err := manager.ensureTrustBundle(t.Context(), newRoot, expiredRoot, newRoot, now.Add(20*time.Second))
	if err != nil {
		t.Fatalf("second pass failed before root activation: %v", err)
	}
	if got := pendingTrigger(bundle2.secret.Annotations, CAExpiredChainRecoveryAnnotation, CAExpiredChainRecoveryHandledAnnotation); got != token {
		t.Fatalf("pending recovery token changed across reconciles: got %q, want %q", got, token)
	}
}

func TestExistingOverlapBundleExpiredRootHandling(t *testing.T) {
	setupCARotationTestGlobals()
	now := time.Now().UTC().Truncate(time.Second)

	expiredRoot, expiredRootPEM, expiredRootKey := testCA(t, now.Add(-48*time.Hour), now.Add(-time.Hour), nil, nil)
	newRoot, newRootPEM, newRootKey := testCA(t, now.Add(-24*time.Hour), now.Add(365*24*time.Hour), nil, nil)
	overlapPEM := append(append([]byte(nil), expiredRootPEM...), newRootPEM...)
	_, expiredIntPEM, _ := testCA(t, now.Add(-24*time.Hour), now.Add(24*time.Hour), expiredRoot, expiredRootKey)
	_, migratedIntPEM, _ := testCA(t, now.Add(-12*time.Hour), now.Add(24*time.Hour), newRoot, newRootKey)

	newBundleSecret := func() *corev1.Secret {
		return &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      istio.RootBundleSecretName,
				Namespace: istio.IstioSystemNamespace,
				Labels:    map[string]string{labels.ManagedByLabel: labels.ManagedByIstioOperator},
			},
			Type: corev1.SecretTypeOpaque,
			Data: map[string][]byte{
				istio.RootCertPEMKey: overlapPEM,
				istio.CACertKey:      overlapPEM,
			},
		}
	}
	newIntermediateSecret := func(intPEM, caPEM []byte) *corev1.Secret {
		return &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "test-istio-kcm-system-child-a-ca", Namespace: istio.IstioSystemNamespace},
			Data: map[string][]byte{
				corev1.TLSCertKey: intPEM,
				istio.CACertKey:   caPEM,
			},
		}
	}

	t.Run("dependent intermediate with recovery disabled returns degraded error", func(t *testing.T) {
		k8sClient := newCARotationTestClient(t, newBundleSecret(), newIntermediateSecret(expiredIntPEM, expiredRootPEM))
		manager := NewCARotationManager(k8sClient, cert.New(k8sClient), multicluster.New(k8sClient), time.Hour, "management", false).
			WithExpiredChainRecovery(false)

		_, err := manager.ensureTrustBundle(t.Context(), newRoot, newRoot, newRoot, now)
		if err == nil || !strings.Contains(err.Error(), "degraded CA hierarchy") {
			t.Fatalf("expected degraded CA hierarchy error, got %v", err)
		}
	})

	t.Run("dependent intermediate with recovery enabled triggers expired-chain recovery", func(t *testing.T) {
		k8sClient := newCARotationTestClient(t, newBundleSecret(), newIntermediateSecret(expiredIntPEM, expiredRootPEM))
		manager := NewCARotationManager(k8sClient, cert.New(k8sClient), multicluster.New(k8sClient), time.Hour, "management", false)

		bundle, err := manager.ensureTrustBundle(t.Context(), newRoot, newRoot, newRoot, now)
		if err != nil {
			t.Fatalf("expected automatic expired-chain recovery, got %v", err)
		}
		if !cert.SameRootSet(bundle.roots, []*x509.Certificate{newRoot}) {
			t.Fatal("expected only valid root in bundle")
		}
		if pendingTrigger(bundle.secret.Annotations, CAExpiredChainRecoveryAnnotation, CAExpiredChainRecoveryHandledAnnotation) == "" {
			t.Fatal("expected expired-chain recovery annotation to be set")
		}
	})

	t.Run("migrated intermediates drop expired overlap root without recovery", func(t *testing.T) {
		for _, recoverEnabled := range []bool{false, true} {
			k8sClient := newCARotationTestClient(t, newBundleSecret(), newIntermediateSecret(migratedIntPEM, newRootPEM))
			manager := NewCARotationManager(k8sClient, cert.New(k8sClient), multicluster.New(k8sClient), time.Hour, "management", false).
				WithExpiredChainRecovery(recoverEnabled)

			bundle, err := manager.ensureTrustBundle(t.Context(), newRoot, newRoot, newRoot, now)
			if err != nil {
				t.Fatalf("recoverEnabled=%v: unexpected error: %v", recoverEnabled, err)
			}
			if !cert.SameRootSet(bundle.roots, []*x509.Certificate{newRoot}) {
				t.Fatalf("recoverEnabled=%v: expected only valid root in bundle", recoverEnabled)
			}
			if got := bundle.secret.Annotations[CAExpiredChainRecoveryAnnotation]; got != "" {
				t.Fatalf("recoverEnabled=%v: unexpected recovery annotation %q when all intermediates already migrated", recoverEnabled, got)
			}
		}
	})
}

func TestReconcileRecoversExpiredActiveRootWithExistingBundle(t *testing.T) {
	setupCARotationTestGlobals()
	now := time.Now().UTC().Truncate(time.Second)

	expiredRoot, expiredRootPEM, expiredRootKey := testCA(t, now.Add(-48*time.Hour), now.Add(-time.Hour), nil, nil)
	expiredInt, expiredIntPEM, expiredIntKey := testCA(t, now.Add(-24*time.Hour), now.Add(24*time.Hour), expiredRoot, expiredRootKey)
	expiredLeafPEM := testLeafPEM(t, now.Add(-10*time.Minute), now.Add(50*time.Minute), expiredInt, expiredIntKey)
	newRoot, newRootPEM, newRootKey := testCA(t, now.Add(-time.Minute), now.Add(365*24*time.Hour), nil, nil)

	activeRootSecret := buildRootSecret(t, istio.RootCASecretName(), expiredRootPEM, expiredRootKey)
	stagedRootSecret := buildRootSecret(t, istio.StagedRootCASecretName(), newRootPEM, newRootKey)
	bundleSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      istio.RootBundleSecretName,
			Namespace: istio.IstioSystemNamespace,
			Labels:    map[string]string{labels.ManagedByLabel: labels.ManagedByIstioOperator},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{
			istio.RootCertPEMKey: expiredRootPEM,
			istio.CACertKey:      expiredRootPEM,
		},
	}
	csrDeploy, istiodDeploy := testControlPlaneDeployments()
	rootCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: istio.RootCertConfigMapName, Namespace: istio.IstioSystemNamespace},
		Data:       map[string]string{istio.RootCertPEMKey: string(expiredRootPEM)},
	}
	mwh, vwh := testIstioWebhooks(expiredRootPEM)

	mgmtCert := &cmv1.Certificate{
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
	mgmtSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: mgmtCert.Spec.SecretName, Namespace: istio.IstioSystemNamespace},
		Data:       map[string][]byte{corev1.TLSCertKey: expiredIntPEM, istio.CACertKey: expiredRootPEM},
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
		Data:       map[string][]byte{corev1.TLSCertKey: append(append([]byte(nil), expiredLeafPEM...), expiredIntPEM...)},
	}

	controller := true
	workload := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "default"}}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Name:      "app-0",
		Namespace: "default",
		Labels:    map[string]string{istioTLSModeLabel: "istio"},
		OwnerReferences: []metav1.OwnerReference{{
			APIVersion: "apps/v1", Kind: "StatefulSet", Name: workload.Name, UID: "app", Controller: &controller,
		}},
	}}

	k8sClient := newCARotationTestClient(
		t,
		activeRootSecret, stagedRootSecret, bundleSecret,
		csrDeploy, istiodDeploy, rootCM, mwh, vwh,
		mgmtCert, mgmtSecret, istiodCert, istiodSecret,
		workload, pod,
	)
	manager := NewCARotationManager(k8sClient, cert.New(k8sClient), multicluster.New(k8sClient), time.Hour, "management", false)
	manager.now = func() time.Time { return now }

	// Step 1: Detects expired activeRoot/bundle, replaces bundle with newRoot, and sets recovery annotation.
	mustReconcile(t, manager)
	token := pendingTrigger(getBundleSecret(t, k8sClient).Annotations, CAExpiredChainRecoveryAnnotation, CAExpiredChainRecoveryHandledAnnotation)
	if token == "" {
		t.Fatal("expected expired-chain recovery annotation to be set on existing bundle")
	}

	// Step 2: Local control plane picks up newRoot -> activates staged root without changing recovery token.
	simulateLocalControlPlaneReady(t, k8sClient)
	mustReconcile(t, manager)
	simulateLocalControlPlaneReady(t, k8sClient)
	mustReconcile(t, manager)
	assertRotationPhase(t, k8sClient, PhaseRootActivation)
	if got := pendingTrigger(getBundleSecret(t, k8sClient).Annotations, CAExpiredChainRecoveryAnnotation, CAExpiredChainRecoveryHandledAnnotation); got != token {
		t.Fatalf("recovery token changed across root activation: got %q, want %q", got, token)
	}

	// Step 3: Intermediate and Istiod leaf reissue under newRoot; recovery restarts Istiod and injected workload.
	mustReconcile(t, manager)
	assertRotationPhase(t, k8sClient, PhaseExpiredChainRecovery)
	assertIssuingCondition(t, k8sClient, mgmtCert.Name, true)

	newMgmtInt, newMgmtIntPEM, newMgmtIntKey := testCA(t, now, now.Add(90*24*time.Hour), newRoot, newRootKey)
	fulfillCertificateSecret(t, k8sClient, mgmtCert, newMgmtIntPEM, newRootPEM)
	mustReconcile(t, manager)
	assertIssuingCondition(t, k8sClient, istiodCert.Name, true)

	newLeafPEM := testLeafPEM(t, now, now.Add(time.Hour), newMgmtInt, newMgmtIntKey)
	fulfillCertificateSecret(t, k8sClient, istiodCert, append(append([]byte(nil), newLeafPEM...), newMgmtIntPEM...), newRootPEM)
	simulateLocalControlPlaneReady(t, k8sClient)
	mustReconcile(t, manager)
	simulateLocalControlPlaneReady(t, k8sClient)
	mustReconcile(t, manager)

	gotWorkload := new(appsv1.StatefulSet)
	if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(workload), gotWorkload); err != nil {
		t.Fatal(err)
	}
	if got := gotWorkload.Spec.Template.Annotations[caRecoveryRestartPodAnnotation]; got != token {
		t.Fatalf("injected workload recovery token = %q, want %q", got, token)
	}
	if got := getBundleSecret(t, k8sClient).Annotations[CAExpiredChainRecoveryHandledAnnotation]; got != token {
		t.Fatalf("recovery handled token = %q, want %q", got, token)
	}
	assertRotationPhase(t, k8sClient, PhaseComplete)
}

func TestRestartInjectedWorkloadsRestartsOwnersOnce(t *testing.T) {
	setupCARotationTestGlobals()
	controller := true
	deployment := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "vmauth", Namespace: "kof"}}
	replicaSet := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{
		Name: "vmauth-abc", Namespace: "kof",
		OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "Deployment", Name: "vmauth", UID: "d", Controller: &controller}},
	}}
	statefulSet := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "vmstorage", Namespace: "kof"}}
	plain := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "plain", Namespace: "kof"}}
	pod := func(name, kind, owner string, injected bool) *corev1.Pod {
		p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: "kof",
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: kind, Name: owner, UID: types.UID(name), Controller: &controller}},
		}}
		if injected {
			p.Labels = map[string]string{istioTLSModeLabel: "istio"}
		}
		return p
	}

	k8sClient := newCARotationTestClient(t,
		deployment, replicaSet, statefulSet, plain,
		pod("vmauth-abc-1", "ReplicaSet", "vmauth-abc", true),
		pod("vmauth-abc-2", "ReplicaSet", "vmauth-abc", true),
		pod("vmstorage-0", "StatefulSet", "vmstorage", true),
		pod("plain-1", "ReplicaSet", "plain-rs", false),
	)

	if err := restartInjectedWorkloads(t.Context(), k8sClient, "token-1"); err != nil {
		t.Fatalf("restart failed: %v", err)
	}

	gotDeployment := new(appsv1.Deployment)
	if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(deployment), gotDeployment); err != nil {
		t.Fatal(err)
	}
	if gotDeployment.Spec.Template.Annotations[caRecoveryRestartPodAnnotation] != "token-1" {
		t.Fatal("injected Deployment was not restarted")
	}
	gotStatefulSet := new(appsv1.StatefulSet)
	if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(statefulSet), gotStatefulSet); err != nil {
		t.Fatal(err)
	}
	if gotStatefulSet.Spec.Template.Annotations[caRecoveryRestartPodAnnotation] != "token-1" {
		t.Fatal("injected StatefulSet was not restarted")
	}
	gotPlain := new(appsv1.Deployment)
	if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(plain), gotPlain); err != nil {
		t.Fatal(err)
	}
	if _, restarted := gotPlain.Spec.Template.Annotations[caRecoveryRestartPodAnnotation]; restarted {
		t.Fatal("workload without sidecar must not be restarted")
	}
}

func TestRestartInjectedWorkloadsWaitsForOnDeleteAndPartitionedPods(t *testing.T) {
	setupCARotationTestGlobals()
	const token = "recovery-1"
	controller := true
	partition := int32(1)
	zero := int32(0)
	onDelete := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Name: "ondelete", Namespace: "app"},
		Spec:       appsv1.StatefulSetSpec{UpdateStrategy: appsv1.StatefulSetUpdateStrategy{Type: appsv1.OnDeleteStatefulSetStrategyType}},
	}
	partitioned := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Name: "partitioned", Namespace: "app"},
		Spec: appsv1.StatefulSetSpec{UpdateStrategy: appsv1.StatefulSetUpdateStrategy{
			Type: appsv1.RollingUpdateStatefulSetStrategyType, RollingUpdate: &appsv1.RollingUpdateStatefulSetStrategy{Partition: &partition},
		}},
	}
	daemon := &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{Name: "daemon", Namespace: "app"},
		Spec:       appsv1.DaemonSetSpec{UpdateStrategy: appsv1.DaemonSetUpdateStrategy{Type: appsv1.OnDeleteDaemonSetStrategyType}},
	}
	rolling := &appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: "rolling", Namespace: "app"}}
	unpartitioned := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Name: "unpartitioned", Namespace: "app"},
		Spec: appsv1.StatefulSetSpec{UpdateStrategy: appsv1.StatefulSetUpdateStrategy{
			Type: appsv1.RollingUpdateStatefulSetStrategyType, RollingUpdate: &appsv1.RollingUpdateStatefulSetStrategy{Partition: &zero},
		}},
	}
	pod := func(name, kind, owner string, updated bool) *corev1.Pod {
		p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: "app",
			Labels:          map[string]string{istioTLSModeLabel: "istio"},
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: kind, Name: owner, UID: types.UID(owner), Controller: &controller}},
		}}
		if updated {
			p.Annotations = map[string]string{caRecoveryRestartPodAnnotation: token}
		}
		return p
	}
	onDeletePod := pod("ondelete-0", "StatefulSet", onDelete.Name, false)
	secondOnDeletePod := pod("ondelete-1", "StatefulSet", onDelete.Name, false)
	partitionPod := pod("partitioned-0", "StatefulSet", partitioned.Name, false)
	daemonPod := pod("daemon-a", "DaemonSet", daemon.Name, false)
	updatedPod := pod("daemon-b", "DaemonSet", daemon.Name, true)
	rollingPod := pod("rolling-a", "DaemonSet", rolling.Name, false)
	unpartitionedPod := pod("unpartitioned-0", "StatefulSet", unpartitioned.Name, false)
	k8sClient := newCARotationTestClient(t, onDelete, partitioned, daemon, rolling, unpartitioned,
		onDeletePod, secondOnDeletePod, partitionPod, daemonPod, updatedPod, rollingPod, unpartitionedPod)

	err := restartInjectedWorkloads(t.Context(), k8sClient, token)
	if err == nil {
		t.Fatal("expected a manual restart blocker")
	}
	for _, name := range []string{"ondelete-0", "ondelete-1", "partitioned-0", "daemon-a"} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("blocker %q does not identify %s", err, name)
		}
	}
	for _, name := range []string{"daemon-b", "rolling-a", "unpartitioned-0"} {
		if strings.Contains(err.Error(), name) {
			t.Errorf("blocker %q unexpectedly includes %s", err, name)
		}
	}
	if !strings.Contains(err.Error(), "manually restart") {
		t.Fatalf("blocker does not explain how to recover: %v", err)
	}
	for _, workload := range []client.Object{onDelete, partitioned, daemon, rolling, unpartitioned} {
		if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(workload), workload); err != nil {
			t.Fatal(err)
		}
		var annotations map[string]string
		switch w := workload.(type) {
		case *appsv1.StatefulSet:
			annotations = w.Spec.Template.Annotations
		case *appsv1.DaemonSet:
			annotations = w.Spec.Template.Annotations
		}
		if annotations[caRecoveryRestartPodAnnotation] != token {
			t.Fatalf("workload %s was not patched", workload.GetName())
		}
	}
	if err := restartInjectedWorkloads(t.Context(), k8sClient, token); err == nil {
		t.Fatal("patched templates must not clear the blocker while old pods remain")
	}

	for _, p := range []*corev1.Pod{onDeletePod, secondOnDeletePod, partitionPod, daemonPod} {
		current := new(corev1.Pod)
		if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(p), current); err != nil {
			t.Fatal(err)
		}
		current.Annotations = map[string]string{caRecoveryRestartPodAnnotation: token}
		if err := k8sClient.Update(t.Context(), current); err != nil {
			t.Fatal(err)
		}
	}
	if err := restartInjectedWorkloads(t.Context(), k8sClient, token); err != nil {
		t.Fatalf("expected recovery to resume after pods pick up the token: %v", err)
	}
}

func TestCertificateChainsToRootChecksValidityWindow(t *testing.T) {
	now := time.Now()
	root, _, rootKey := testCA(t, now.Add(-time.Hour), now.Add(48*time.Hour), nil, nil)

	t.Run("valid intermediate", func(t *testing.T) {
		intermediate, _, _ := testCA(t, now.Add(-time.Minute), now.Add(24*time.Hour), root, rootKey)
		if !cert.ChainsToRootAt(intermediate, root, now) {
			t.Fatal("valid intermediate should chain to the current root")
		}
	})
	t.Run("expired intermediate", func(t *testing.T) {
		intermediate, _, _ := testCA(t, now.Add(-48*time.Hour), now.Add(-time.Hour), root, rootKey)
		if cert.ChainsToRootAt(intermediate, root, now) {
			t.Fatal("expired intermediate must not be considered migrated")
		}
	})
	t.Run("intermediate outlives root", func(t *testing.T) {
		intermediate, _, _ := testCA(t, now.Add(-time.Minute), now.Add(72*time.Hour), root, rootKey)
		if cert.ChainsToRootAt(intermediate, root, now) {
			t.Fatal("intermediate extending beyond the root must not be considered migrated")
		}
	})
	t.Run("expired root", func(t *testing.T) {
		expiredRoot, _, expKey := testCA(t, now.Add(-48*time.Hour), now.Add(-time.Minute), nil, nil)
		intermediate, _, _ := testCA(t, now.Add(-48*time.Hour), now.Add(time.Hour), expiredRoot, expKey)
		if cert.ChainsToRootAt(intermediate, expiredRoot, now) {
			t.Fatal("intermediate under an expired root must not be considered valid")
		}
	})
}

func TestActivateStagedRootCopiesSigningMaterialToActiveSecret(t *testing.T) {
	setupCARotationTestGlobals()
	_, rootPEM, rootKey := testCA(t, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour), nil, nil)
	staged := buildRootSecret(t, istio.StagedRootCASecretName(), rootPEM, rootKey)

	k8sClient := newCARotationTestClient(t, staged)
	manager := NewCARotationManager(k8sClient, cert.New(k8sClient), multicluster.New(k8sClient), time.Hour, "management", false)

	if err := manager.activateStagedRoot(t.Context(), staged); err != nil {
		t.Fatalf("failed to activate staged root: %v", err)
	}
	active := new(corev1.Secret)
	if err := k8sClient.Get(t.Context(), types.NamespacedName{Name: istio.RootCASecretName(), Namespace: istio.IstioSystemNamespace}, active); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(active.Data[corev1.TLSCertKey], rootPEM) ||
		!bytes.Equal(active.Data[corev1.TLSPrivateKeyKey], staged.Data[corev1.TLSPrivateKeyKey]) {
		t.Fatal("active root Secret does not contain staged signing material")
	}
	if active.Labels[labels.ManagedByLabel] != labels.ManagedByIstioOperator {
		t.Fatal("active root Secret is not marked as operator-managed")
	}
	if len(cert.ParseCertificates(active.Data[istio.CACertKey])) != 1 {
		t.Fatal("active root Secret is missing its public CA certificate")
	}
}

func TestFullRolloverRepeatedAndFailedChildIsolation(t *testing.T) {
	setupCARotationTestGlobals()
	now := time.Now().UTC().Truncate(time.Second)
	currentTime := now

	root1, root1PEM, root1Key := testCA(t, now.Add(-2*time.Hour), now.Add(180*24*time.Hour), nil, nil)
	mgmtInt1, mgmtInt1PEM, mgmtInt1Key := testCA(t, now.Add(-time.Hour), now.Add(90*24*time.Hour), root1, root1Key)
	childAInt1, childAInt1PEM, _ := testCA(t, now.Add(-time.Hour), now.Add(90*24*time.Hour), root1, root1Key)
	childBInt1, childBInt1PEM, _ := testCA(t, now.Add(-time.Hour), now.Add(90*24*time.Hour), root1, root1Key)
	istiodLeaf1PEM := testLeafPEM(t, now.Add(-10*time.Minute), now.Add(50*time.Minute), mgmtInt1, mgmtInt1Key)

	activeRootSecret := buildRootSecret(t, istio.RootCASecretName(), root1PEM, root1Key)
	csrDeploy, istiodDeploy := testControlPlaneDeployments()
	rootCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: istio.RootCertConfigMapName, Namespace: istio.IstioSystemNamespace},
		Data:       map[string]string{istio.RootCertPEMKey: string(root1PEM)},
	}
	mwh, vwh := testIstioWebhooks(root1PEM)

	mgmtCert := &cmv1.Certificate{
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
	mgmtSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: mgmtCert.Spec.SecretName, Namespace: istio.IstioSystemNamespace},
		Data:       map[string][]byte{corev1.TLSCertKey: mgmtInt1PEM, istio.CACertKey: root1PEM},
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
		Data:       map[string][]byte{corev1.TLSCertKey: append(append([]byte(nil), istiodLeaf1PEM...), mgmtInt1PEM...)},
	}

	cdA := testMemberCluster("cluster-a")
	cdB := testMemberCluster("cluster-b")
	certA, secretA := testChildIntermediate(cdA, childAInt1PEM, root1PEM)
	certB, secretB := testChildIntermediate(cdB, childBInt1PEM, root1PEM)
	_ = childAInt1
	_ = childBInt1

	k8sClient := newCARotationTestClient(
		t,
		activeRootSecret, csrDeploy, istiodDeploy, rootCM, mwh, vwh,
		mgmtCert, mgmtSecret, istiodCert, istiodSecret,
		cdA, cdB, certA, secretA, certB, secretB,
	)
	manager := NewCARotationManager(k8sClient, cert.New(k8sClient), multicluster.New(k8sClient), time.Hour, "management", false)
	manager.now = func() time.Time { return currentTime }

	// Stage replacement Root 2 (with a new private key).
	root2, root2PEM, root2Key := testCA(t, now.Add(-time.Minute), now.Add(3650*24*time.Hour), nil, nil)
	if err := k8sClient.Create(t.Context(), buildRootSecret(t, istio.StagedRootCASecretName(), root2PEM, root2Key)); err != nil {
		t.Fatal(err)
	}

	// Step 1: Bundle is created with [root1, root2]; local rollout starts; child MCS objects are created in parallel.
	mustReconcile(t, manager)
	assertRotationPhase(t, k8sClient, PhaseTrustBundleRollout)

	// Simulate local istio-csr + istiod + webhooks picking up overlap bundle.
	simulateLocalControlPlaneReady(t, k8sClient)
	mustReconcile(t, manager)
	// Second reconcile completes istiod rollout after csr published ConfigMap.
	simulateLocalControlPlaneReady(t, k8sClient)
	mustReconcile(t, manager)
	assertRotationPhase(t, k8sClient, PhaseRootActivation)

	// Step 2: Simulate healthy cluster-a deploying overlap bundle while cluster-b is unreachable.
	markClusterMCSDeployed(t, k8sClient, cdA, true)
	markClusterMCSDeployed(t, k8sClient, cdB, false)

	mustReconcile(t, manager)
	assertRotationPhase(t, k8sClient, PhaseIntermediateReissuance)

	// Healthy management and cluster-a Certificates must have Issuing=True requested, while unreachable cluster-b must NOT yet be reissued.
	assertIssuingCondition(t, k8sClient, mgmtCert.Name, true)
	assertIssuingCondition(t, k8sClient, certA.Name, true)
	assertIssuingCondition(t, k8sClient, certB.Name, false)

	// Fulfill cert-manager issuance for mgmtCert and certA under Root 2.
	mgmtInt2, mgmtInt2PEM, mgmtInt2Key := testCA(t, currentTime, currentTime.Add(90*24*time.Hour), root2, root2Key)
	_, childAInt2PEM, _ := testCA(t, currentTime, currentTime.Add(90*24*time.Hour), root2, root2Key)
	fulfillCertificateSecret(t, k8sClient, mgmtCert, mgmtInt2PEM, root2PEM)
	fulfillCertificateSecret(t, k8sClient, certA, childAInt2PEM, root2PEM)

	// Reconcile propagates cluster-a's new CA secret, triggers CSR rollout for new local signer, and requests istiod leaf renewal!
	mustReconcile(t, manager)
	assertIssuingCondition(t, k8sClient, istiodCert.Name, true)
	istiodLeaf2PEM := testLeafPEM(t, currentTime, currentTime.Add(time.Hour), mgmtInt2, mgmtInt2Key)
	fulfillCertificateSecret(t, k8sClient, istiodCert, append(append([]byte(nil), istiodLeaf2PEM...), mgmtInt2PEM...), root2PEM)
	simulateLocalControlPlaneReady(t, k8sClient)
	markClusterMCSDeployed(t, k8sClient, cdA, true)

	// Because cluster-b is still offline, Root 1 MUST NOT be retired even if time advances!
	currentTime = currentTime.Add(2 * time.Hour)
	// Refresh short-lived istiod leaf as cert-manager's 30m periodic renewal would in a live cluster.
	istiodLeafRefreshedPEM := testLeafPEM(t, currentTime.Add(-5*time.Minute), currentTime.Add(55*time.Minute), mgmtInt2, mgmtInt2Key)
	fulfillCertificateSecret(t, k8sClient, istiodCert, append(append([]byte(nil), istiodLeafRefreshedPEM...), mgmtInt2PEM...), root2PEM)

	mustReconcile(t, manager)
	assertRotationPhase(t, k8sClient, PhaseIntermediateReissuance)
	bundle := getBundleSecret(t, k8sClient)
	if !cert.ContainsAllRoots(cert.ParseCertificates(bundle.Data[istio.RootCertPEMKey]), []*x509.Certificate{root1, root2}) {
		t.Fatal("retiring root was prematurely removed while cluster-b remained unmigrated")
	}

	// Step 3: cluster-b recovers and deploys overlap bundle -> intermediate reissued -> deploys new CA secret -> enters leaf-drain.
	markClusterMCSDeployed(t, k8sClient, cdB, true)
	mustReconcile(t, manager)
	assertIssuingCondition(t, k8sClient, certB.Name, true)
	_, childBInt2PEM, _ := testCA(t, currentTime, currentTime.Add(90*24*time.Hour), root2, root2Key)
	fulfillCertificateSecret(t, k8sClient, certB, childBInt2PEM, root2PEM)
	mustReconcile(t, manager)
	markClusterMCSDeployed(t, k8sClient, cdB, true)

	mustReconcile(t, manager)
	assertRotationPhase(t, k8sClient, PhaseLeafDrain)

	// Step 4: Advance past leafLifetime -> retires Root 1 -> waits for local & child convergence -> complete!
	currentTime = currentTime.Add(time.Hour + time.Minute)
	istiodLeafPostDrainPEM := testLeafPEM(t, currentTime.Add(-5*time.Minute), currentTime.Add(55*time.Minute), mgmtInt2, mgmtInt2Key)
	fulfillCertificateSecret(t, k8sClient, istiodCert, append(append([]byte(nil), istiodLeafPostDrainPEM...), mgmtInt2PEM...), root2PEM)

	mustReconcile(t, manager)
	assertRotationPhase(t, k8sClient, PhaseTrustBundleRetirementRollout)

	// Before local ConfigMap/webhooks drop Root 1, must NOT report complete!
	mustReconcile(t, manager)
	assertRotationPhase(t, k8sClient, PhaseTrustBundleRetirementRollout)

	// Converge local control plane and child MCS to single-root [root2].
	simulateLocalControlPlaneReady(t, k8sClient)
	mustReconcile(t, manager)
	simulateLocalControlPlaneReady(t, k8sClient)
	markClusterMCSDeployed(t, k8sClient, cdA, true)
	markClusterMCSDeployed(t, k8sClient, cdB, true)
	mustReconcile(t, manager)
	assertRotationPhase(t, k8sClient, PhaseComplete)

	bundle = getBundleSecret(t, k8sClient)
	if !cert.SameRootSet(cert.ParseCertificates(bundle.Data[istio.RootCertPEMKey]), []*x509.Certificate{root2}) {
		t.Fatal("completed bundle should contain only root2")
	}

	// Step 5: Second rollover (Root 2 -> Root 3) verifies no root accumulation.
	root3, root3PEM, root3Key := testCA(t, currentTime, currentTime.Add(3650*24*time.Hour), nil, nil)
	staged := buildRootSecret(t, istio.StagedRootCASecretName(), root3PEM, root3Key)
	if err := k8sClient.Update(t.Context(), staged); err != nil {
		t.Fatal(err)
	}
	mustReconcile(t, manager)
	bundle = getBundleSecret(t, k8sClient)
	if !cert.SameRootSet(cert.ParseCertificates(bundle.Data[istio.RootCertPEMKey]), []*x509.Certificate{root2, root3}) {
		t.Fatal("second rollover should contain only root2 and root3 without root1")
	}
}

func setupCARotationTestGlobals() {
	record.DefaultRecorder = events.NewFakeRecorder(64)
	istio.IstioSystemNamespace = testIstioSystemNamespace
	istio.IstioReleaseName = testIstioReleaseName
	istio.ReleaseVersion = "0-6-1"
}

func newCARotationTestClient(t *testing.T, objects ...client.Object) client.Client {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		k8sscheme.AddToScheme,
		cmv1.AddToScheme,
		kcmv1beta1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	return fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&appsv1.Deployment{}, &cmv1.Certificate{}, &kcmv1beta1.MultiClusterService{}).
		WithObjects(objects...).
		Build()
}

func buildRootSecret(t *testing.T, name string, certPEM []byte, key *ecdsa.PrivateKey) *corev1.Secret {
	t.Helper()
	privateKeyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: istio.IstioSystemNamespace},
		Type:       corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey:       certPEM,
			corev1.TLSPrivateKeyKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKeyDER}),
			istio.CACertKey:         certPEM,
		},
	}
}

func testControlPlaneDeployments() (*appsv1.Deployment, *appsv1.Deployment) {
	replicas := int32(1)
	csr := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "cert-manager-istio-csr", Namespace: istio.IstioSystemNamespace, Generation: 1},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "cert-manager-istio-csr"}}},
			},
		},
	}
	istiod := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "istiod",
			Namespace:  istio.IstioSystemNamespace,
			Labels:     map[string]string{"app": "istiod"},
			Generation: 1,
		},
		Spec: appsv1.DeploymentSpec{Replicas: &replicas},
	}
	return csr, istiod
}

func testIstioWebhooks(caBundle []byte) (*admissionregistrationv1.MutatingWebhookConfiguration, *admissionregistrationv1.ValidatingWebhookConfiguration) {
	svc := &admissionregistrationv1.ServiceReference{Name: "istiod", Namespace: istio.IstioSystemNamespace}
	mwh := &admissionregistrationv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "istio-sidecar-injector"},
		Webhooks: []admissionregistrationv1.MutatingWebhook{{
			Name:         "sidecar-injector.istio.io",
			ClientConfig: admissionregistrationv1.WebhookClientConfig{Service: svc, CABundle: caBundle},
		}},
	}
	vwh := &admissionregistrationv1.ValidatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "istiod-default-validator"},
		Webhooks: []admissionregistrationv1.ValidatingWebhook{{
			Name:         "validation.istio.io",
			ClientConfig: admissionregistrationv1.WebhookClientConfig{Service: svc, CABundle: caBundle},
		}},
	}
	return mwh, vwh
}

func testMemberCluster(name string) *kcmv1beta1.ClusterDeployment {
	return &kcmv1beta1.ClusterDeployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: "kcm-system",
			Labels: map[string]string{
				labels.IstioRoleLabel: labels.IstioRoleLabelMemberValue,
				labels.IstioMeshLabel: "mesh-a",
			},
		},
	}
}

func testChildIntermediate(cd *kcmv1beta1.ClusterDeployment, intPEM, rootPEM []byte) (*cmv1.Certificate, *corev1.Secret) {
	secretName := cert.GetCASecretName(cd.Name, cd.Namespace)
	certificate := &cmv1.Certificate{
		ObjectMeta: metav1.ObjectMeta{
			Name:      cert.GetCertName(cd.Name, cd.Namespace),
			Namespace: istio.IstioSystemNamespace,
			Labels: map[string]string{
				labels.ManagedByLabel:        labels.ManagedByIstioOperator,
				labels.ClusterNameLabel:      cd.Name,
				labels.ClusterNamespaceLabel: cd.Namespace,
			},
		},
		Spec: cmv1.CertificateSpec{
			IsCA:       true,
			SecretName: secretName,
			IssuerRef:  cmmetav1.ObjectReference{Name: istio.RootCAIssuerName()},
		},
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: istio.IstioSystemNamespace},
		Data:       map[string][]byte{corev1.TLSCertKey: intPEM, istio.CACertKey: rootPEM},
	}
	return certificate, secret
}

func simulateLocalControlPlaneReady(t *testing.T, c client.Client) {
	t.Helper()
	bundle := getBundleSecret(t, c)
	bundlePEM := bundle.Data[istio.RootCertPEMKey]

	var deployments appsv1.DeploymentList
	if err := c.List(t.Context(), &deployments, client.InNamespace(istio.IstioSystemNamespace)); err != nil {
		t.Fatal(err)
	}
	for i := range deployments.Items {
		d := &deployments.Items[i]
		d.Status.ObservedGeneration = d.Generation
		d.Status.Replicas = 1
		d.Status.UpdatedReplicas = 1
		d.Status.AvailableReplicas = 1
		if err := c.Status().Update(t.Context(), d); err != nil {
			t.Fatal(err)
		}
	}

	cm := new(corev1.ConfigMap)
	if err := c.Get(t.Context(), types.NamespacedName{Name: istio.RootCertConfigMapName, Namespace: istio.IstioSystemNamespace}, cm); err != nil {
		t.Fatal(err)
	}
	cm.Data[istio.RootCertPEMKey] = string(bundlePEM)
	if err := c.Update(t.Context(), cm); err != nil {
		t.Fatal(err)
	}

	mwh := new(admissionregistrationv1.MutatingWebhookConfiguration)
	if err := c.Get(t.Context(), types.NamespacedName{Name: "istio-sidecar-injector"}, mwh); err != nil {
		t.Fatal(err)
	}
	mwh.Webhooks[0].ClientConfig.CABundle = append([]byte(nil), bundlePEM...)
	if err := c.Update(t.Context(), mwh); err != nil {
		t.Fatal(err)
	}

	vwh := new(admissionregistrationv1.ValidatingWebhookConfiguration)
	if err := c.Get(t.Context(), types.NamespacedName{Name: "istiod-default-validator"}, vwh); err != nil {
		t.Fatal(err)
	}
	vwh.Webhooks[0].ClientConfig.CABundle = append([]byte(nil), bundlePEM...)
	if err := c.Update(t.Context(), vwh); err != nil {
		t.Fatal(err)
	}
}

func markClusterMCSDeployed(t *testing.T, c client.Client, cd *kcmv1beta1.ClusterDeployment, deployed bool) {
	t.Helper()
	for _, name := range []string{multicluster.MultiClusterServiceName(cd.Name, cd.Namespace), multicluster.RootBundleMultiClusterServiceName} {
		markMCSDeployedOnCluster(t, c, name, cd, deployed)
	}
}

func markMCSDeployedOnCluster(t *testing.T, c client.Client, name string, cd *kcmv1beta1.ClusterDeployment, deployed bool) {
	t.Helper()
	mcs := new(kcmv1beta1.MultiClusterService)
	if err := c.Get(t.Context(), types.NamespacedName{Name: name}, mcs); err != nil {
		t.Fatal(err)
	}
	mcs.Status.ObservedGeneration = mcs.Generation
	for i := range mcs.Status.MatchingClusters {
		match := &mcs.Status.MatchingClusters[i]
		if match.Name == cd.Name && match.Namespace == cd.Namespace {
			match.Deployed = deployed
			if err := c.Status().Update(t.Context(), mcs); err != nil {
				t.Fatal(err)
			}
			return
		}
	}
	mcs.Status.MatchingClusters = append(mcs.Status.MatchingClusters, kcmv1beta1.MatchingCluster{
		ObjectReference: &corev1.ObjectReference{Name: cd.Name, Namespace: cd.Namespace},
		Deployed:        deployed,
	})
	if err := c.Status().Update(t.Context(), mcs); err != nil {
		t.Fatal(err)
	}
}

func fulfillCertificateSecret(t *testing.T, c client.Client, certificate *cmv1.Certificate, tlsPEM, caPEM []byte) {
	t.Helper()
	secret := new(corev1.Secret)
	if err := c.Get(t.Context(), types.NamespacedName{Name: certificate.Spec.SecretName, Namespace: certificate.Namespace}, secret); err != nil {
		t.Fatal(err)
	}
	secret.Data[corev1.TLSCertKey] = tlsPEM
	secret.Data[istio.CACertKey] = caPEM
	if err := c.Update(t.Context(), secret); err != nil {
		t.Fatal(err)
	}

	latest := new(cmv1.Certificate)
	if err := c.Get(t.Context(), types.NamespacedName{Name: certificate.Name, Namespace: certificate.Namespace}, latest); err != nil {
		t.Fatal(err)
	}
	latest.Status.Conditions = nil
	if err := c.Status().Update(t.Context(), latest); err != nil {
		t.Fatal(err)
	}
}

func mustReconcile(t *testing.T, manager *CARotationManager) {
	t.Helper()
	if err := manager.reconcile(t.Context()); err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
}

func getBundleSecret(t *testing.T, c client.Client) *corev1.Secret {
	t.Helper()
	bundle := new(corev1.Secret)
	if err := c.Get(t.Context(), types.NamespacedName{Name: istio.RootBundleSecretName, Namespace: istio.IstioSystemNamespace}, bundle); err != nil {
		t.Fatal(err)
	}
	return bundle
}

func assertRotationPhase(t *testing.T, c client.Client, expected string) {
	t.Helper()
	bundle := getBundleSecret(t, c)
	if got := bundle.Annotations[CARotationPhaseAnnotation]; got != expected {
		t.Fatalf("expected rotation phase %q, got %q (message: %q)", expected, got, bundle.Annotations[CARotationMessageAnnotation])
	}
}

func assertIssuingCondition(t *testing.T, c client.Client, certName string, expected bool) {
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

func TestRootRenewalWithSameKeyDoesNotForceIntermediateReissuance(t *testing.T) {
	now := time.Now()
	root1, _, rootKey := testCA(t, now.Add(-24*time.Hour), now.Add(30*24*time.Hour), nil, nil)
	intermediate, _, _ := testCA(t, now.Add(-time.Hour), now.Add(15*24*time.Hour), root1, rootKey)

	// Re-issue root CA using the exact same private key with an extended expiry.
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(now.UnixNano() + 1),
		Subject:               root1.Subject,
		Issuer:                root1.Subject,
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root2, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	if !cert.ChainsToRootAt(intermediate, root2, now) {
		t.Fatal("existing intermediate signed by the same root key should remain valid under the renewed root")
	}
}

func testLeafPEM(
	t *testing.T,
	notBefore, notAfter time.Time,
	parent *x509.Certificate,
	parentKey *ecdsa.PrivateKey,
) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "istiod.istio-system.svc"},
		DNSNames:              []string{"istiod.istio-system.svc"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: pemCertificateType, Bytes: der})
}

func testCA(
	t interface {
		Helper()
		Fatal(args ...any)
	},
	notBefore, notAfter time.Time,
	parent *x509.Certificate,
	parentKey *ecdsa.PrivateKey,
) (*x509.Certificate, []byte, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "test ca", Organization: []string{"Istio"}},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	if parent == nil {
		template.Subject.CommonName = "test root"
		template.Issuer = template.Subject
		parent = template
		parentKey = key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate, pem.EncodeToMemory(&pem.Block{Type: pemCertificateType, Bytes: der}), key
}
