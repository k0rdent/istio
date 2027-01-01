package cert

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	stderrors "errors"
	"math/big"
	"reflect"
	"strings"
	"testing"
	"time"

	kcmv1beta1 "github.com/K0rdent/kcm/api/v1beta1"
	cmapiutil "github.com/cert-manager/cert-manager/pkg/api/util"
	cmv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmetav1 "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	"github.com/k0rdent/istio/istio-operator/internal/controller/istio"
	"github.com/k0rdent/istio/istio-operator/internal/controller/record"
	"github.com/k0rdent/istio/istio-operator/internal/labels"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	k8sscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

const (
	testIstioNamespace   = "istio-system"
	testIstioReleaseName = "test-istio"
)

func TestCertificateSettingsValidate(t *testing.T) {
	valid := DefaultCertificateSettings()
	if err := valid.Validate(); err != nil {
		t.Fatalf("default settings should be valid: %v", err)
	}

	cases := []struct {
		name     string
		settings CertificateSettings
	}{
		{
			name:     "non-positive intermediate duration",
			settings: CertificateSettings{IntermediateDuration: 0, IntermediateRenewBefore: time.Hour, MaximumLeafDuration: time.Minute},
		},
		{
			name:     "renewBefore equals duration",
			settings: CertificateSettings{IntermediateDuration: 2 * time.Hour, IntermediateRenewBefore: 2 * time.Hour, MaximumLeafDuration: time.Minute},
		},
		{
			name:     "non-positive leaf duration",
			settings: CertificateSettings{IntermediateDuration: 4 * time.Hour, IntermediateRenewBefore: 2 * time.Hour, MaximumLeafDuration: 0},
		},
		{
			name:     "leaf duration not smaller than renewBefore",
			settings: CertificateSettings{IntermediateDuration: 4 * time.Hour, IntermediateRenewBefore: time.Hour, MaximumLeafDuration: time.Hour},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.settings.Validate(); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestTryCreateForClusterRejectsIntermediateLongerThanRootRemainder(t *testing.T) {
	istio.IstioSystemNamespace = testIstioNamespace
	istio.IstioReleaseName = testIstioReleaseName
	root := testRootSecret(t, 30*24*time.Hour)
	k8sClient := newCertManagerTestClient(t, root)
	manager := NewWithSettings(k8sClient, CertificateSettings{
		IntermediateDuration:    90 * 24 * time.Hour,
		IntermediateRenewBefore: 30 * 24 * time.Hour,
		MaximumLeafDuration:     time.Hour,
	})

	err := manager.TryCreateForCluster(t.Context(), "management", testIstioNamespace)
	if err == nil || !strings.Contains(err.Error(), "renew the root CA first") {
		t.Fatalf("expected a root-expiry diagnostic, got %v", err)
	}
	if stderrors.Is(err, ErrWaitingForRootActivation) {
		t.Fatalf("expected a hard error without a staged root, got %v", err)
	}
}

func TestTryCreateForClusterWaitsForRootActivationWhenStagedRootIsValid(t *testing.T) {
	istio.IstioSystemNamespace = testIstioNamespace
	istio.IstioReleaseName = testIstioReleaseName
	settings := CertificateSettings{
		IntermediateDuration:    3 * time.Hour,
		IntermediateRenewBefore: 2 * time.Hour,
		MaximumLeafDuration:     time.Hour,
	}

	expiredRoot := testRootSecret(t, -time.Minute)
	staged := testRootSecret(t, 5*time.Hour)
	staged.Name = istio.StagedRootCASecretName()
	err := NewWithSettings(newCertManagerTestClient(t, expiredRoot, staged), settings).
		TryCreateForCluster(t.Context(), "cluster-a", "kcm-system")
	if !stderrors.Is(err, ErrWaitingForRootActivation) || !strings.Contains(err.Error(), "not currently valid") {
		t.Fatalf("expected a wait for root activation, got %v", err)
	}

	shortStaged := testRootSecret(t, 2*time.Hour)
	shortStaged.Name = istio.StagedRootCASecretName()
	err = NewWithSettings(newCertManagerTestClient(t, testRootSecret(t, -time.Minute), shortStaged), settings).
		TryCreateForCluster(t.Context(), "cluster-a", "kcm-system")
	if err == nil || stderrors.Is(err, ErrWaitingForRootActivation) {
		t.Fatalf("expected a hard error when the staged root cannot sign, got %v", err)
	}
}

func TestExternalIssuerCreatesUpdatesAndRenewsIntermediate(t *testing.T) {
	istio.IstioSystemNamespace = testIstioNamespace
	istio.IstioReleaseName = testIstioReleaseName
	oldRecorder := record.DefaultRecorder
	record.DefaultRecorder = new(events.FakeRecorder)
	t.Cleanup(func() { record.DefaultRecorder = oldRecorder })
	for _, tc := range []struct {
		name    string
		config  cmv1.IssuerConfig
		objects func(*testing.T) []client.Object
	}{
		{
			name:   "CA issuer with differently named secret",
			config: cmv1.IssuerConfig{CA: &cmv1.CAIssuer{SecretName: "external-signing-ca"}},
			objects: func(t *testing.T) []client.Object {
				secret := testRootSecret(t, 365*24*time.Hour)
				secret.Name = "external-signing-ca"
				return []client.Object{secret}
			},
		},
		{
			name:    "remote vault issuer without local root",
			config:  cmv1.IssuerConfig{Vault: &cmv1.VaultIssuer{Server: "https://vault.example.test", Path: "pki/sign/istio"}},
			objects: func(*testing.T) []client.Object { return nil },
		},
		{
			name:   "remote issuer ignores stale managed root",
			config: cmv1.IssuerConfig{Vault: &cmv1.VaultIssuer{Server: "https://vault.example.test", Path: "pki/sign/istio"}},
			objects: func(t *testing.T) []client.Object {
				return []client.Object{testRootSecret(t, -time.Hour)}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issuer := &cmv1.Issuer{
				ObjectMeta: metav1.ObjectMeta{Name: istio.RootCAIssuerName(), Namespace: testIstioNamespace},
				Spec:       cmv1.IssuerSpec{IssuerConfig: tc.config},
			}
			objects := append(tc.objects(t), issuer)
			k8sClient := newCertManagerTestClient(t, objects...)
			manager := New(k8sClient).WithRootCAManaged(false)
			key := types.NamespacedName{Name: GetCertName("cluster-a", "kcm-system"), Namespace: testIstioNamespace}

			cluster := &kcmv1beta1.ClusterDeployment{ObjectMeta: metav1.ObjectMeta{Name: "cluster-a", Namespace: "kcm-system"}}
			if err := manager.TryCreate(t.Context(), cluster); err != nil {
				t.Fatalf("external issuer could not create intermediate: %v", err)
			}
			created := new(cmv1.Certificate)
			if err := k8sClient.Get(t.Context(), key, created); err != nil {
				t.Fatal(err)
			}
			if created.Spec.IssuerRef.Name != issuer.Name || created.Spec.IssuerRef.Kind != "Issuer" || created.Spec.IssuerRef.Group != "cert-manager.io" {
				t.Fatalf("created certificate references wrong issuer: %+v", created.Spec.IssuerRef)
			}

			manager.settings.IntermediateDuration = 120 * 24 * time.Hour
			if err := manager.TryCreateForCluster(t.Context(), "cluster-a", "kcm-system"); err != nil {
				t.Fatalf("external issuer could not update intermediate policy: %v", err)
			}
			updated := new(cmv1.Certificate)
			if err := k8sClient.Get(t.Context(), key, updated); err != nil {
				t.Fatal(err)
			}
			if updated.Spec.Duration == nil || updated.Spec.Duration.Duration != manager.settings.IntermediateDuration {
				t.Fatalf("intermediate duration was not updated: %v", updated.Spec.Duration)
			}
			if err := manager.RenewManagedCertificate(t.Context(), key.Name); err != nil {
				t.Fatalf("external issuer could not renew intermediate: %v", err)
			}
			if err := k8sClient.Get(t.Context(), key, updated); err != nil {
				t.Fatal(err)
			}
			if !cmapiutil.CertificateHasCondition(updated, cmv1.CertificateCondition{
				Type: cmv1.CertificateConditionIssuing, Status: cmmetav1.ConditionTrue,
			}) {
				t.Fatal("external issuer renewal was not requested")
			}
			gotIssuer := new(cmv1.Issuer)
			if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(issuer), gotIssuer); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(gotIssuer.Spec, issuer.Spec) {
				t.Fatal("external issuer was modified")
			}
		})
	}
}

func TestManagedRootStillRequiresSigningSecret(t *testing.T) {
	istio.IstioSystemNamespace = testIstioNamespace
	istio.IstioReleaseName = testIstioReleaseName
	k8sClient := newCertManagerTestClient(t)
	err := New(k8sClient).TryCreateForCluster(t.Context(), "cluster-a", "kcm-system")
	if err == nil || !strings.Contains(err.Error(), "failed to read current Istio root CA") {
		t.Fatalf("expected a missing managed-root error, got %v", err)
	}
	certificate := new(cmv1.Certificate)
	err = k8sClient.Get(t.Context(), types.NamespacedName{Name: GetCertName("cluster-a", "kcm-system"), Namespace: testIstioNamespace}, certificate)
	if !apierrors.IsNotFound(err) {
		t.Fatalf("expected no certificate to be created, got %v", err)
	}
}

func TestTryCreateForClusterPreservesLegacyCertUntilReplacementReady(t *testing.T) {
	istio.IstioSystemNamespace = testIstioNamespace
	istio.IstioReleaseName = testIstioReleaseName
	root := testRootSecret(t, 365*24*time.Hour)
	legacyCert := &cmv1.Certificate{
		ObjectMeta: metav1.ObjectMeta{
			Name:      getDeprecatedCertName("cluster-a", "kcm-system"),
			Namespace: testIstioNamespace,
			Labels:    map[string]string{labels.ManagedByLabel: labels.ManagedByIstioOperator},
		},
		Spec: cmv1.CertificateSpec{
			IsCA:       true,
			SecretName: getDeprecatedCertName("cluster-a", "kcm-system"),
			IssuerRef:  cmmetav1.ObjectReference{Name: istio.RootCAIssuerName()},
		},
	}
	k8sClient := newCertManagerTestClient(t, root, legacyCert)
	manager := New(k8sClient)

	if err := manager.TryCreateForCluster(t.Context(), "cluster-a", "kcm-system"); err != nil {
		t.Fatalf("TryCreateForCluster failed: %v", err)
	}

	// Legacy Certificate must remain while replacement Secret and root bundle are not yet ready.
	stillPresent := new(cmv1.Certificate)
	if err := k8sClient.Get(t.Context(), types.NamespacedName{Name: legacyCert.Name, Namespace: testIstioNamespace}, stillPresent); err != nil {
		t.Fatalf("legacy Certificate was deleted before replacement Secret and trust bundle were ready: %v", err)
	}

	// Once root bundle and replacement Secret exist with a valid certificate, legacy Certificate is retired.
	bundle := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: istio.RootBundleSecretName, Namespace: testIstioNamespace},
		Data:       map[string][]byte{istio.RootCertPEMKey: root.Data[corev1.TLSCertKey]},
	}
	replacementSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: GetCASecretName("cluster-a", "kcm-system"), Namespace: testIstioNamespace},
		Data:       map[string][]byte{corev1.TLSCertKey: root.Data[corev1.TLSCertKey]},
	}
	if err := k8sClient.Create(t.Context(), bundle); err != nil {
		t.Fatal(err)
	}
	if err := k8sClient.Create(t.Context(), replacementSecret); err != nil {
		t.Fatal(err)
	}

	if err := manager.TryCreateForCluster(t.Context(), "cluster-a", "kcm-system"); err != nil {
		t.Fatalf("second TryCreateForCluster failed: %v", err)
	}
	if err := k8sClient.Get(t.Context(), types.NamespacedName{Name: legacyCert.Name, Namespace: testIstioNamespace}, stillPresent); err == nil {
		t.Fatal("expected legacy Certificate to be retired once replacement Secret and root bundle are ready")
	}
}

func TestCreateOrUpdateConvergesPolicyPreservingUnrelatedSettingsAndLabels(t *testing.T) {
	istio.IstioSystemNamespace = testIstioNamespace
	istio.IstioReleaseName = testIstioReleaseName
	root := testRootSecret(t, 365*24*time.Hour)
	historyLimit := int32(3)
	renewBeforePercentage := int32(23)
	existing := &cmv1.Certificate{
		ObjectMeta: metav1.ObjectMeta{
			Name:      GetCertName("cluster-a", "kcm-system"),
			Namespace: testIstioNamespace,
			Labels:    map[string]string{labels.ManagedByLabel: labels.ManagedByIstioOperator},
		},
		Spec: cmv1.CertificateSpec{
			IsCA:                  true,
			SecretName:            GetCASecretName("cluster-a", "kcm-system"),
			RevisionHistoryLimit:  &historyLimit,
			RenewBeforePercentage: &renewBeforePercentage,
			PrivateKey: &cmv1.CertificatePrivateKey{
				Algorithm: cmv1.ECDSAKeyAlgorithm,
				Size:      256,
			},
			IssuerRef: cmmetav1.ObjectReference{Name: istio.RootCAIssuerName(), Kind: "Issuer", Group: "cert-manager.io"},
		},
	}
	k8sClient := newCertManagerTestClient(t, root, existing)
	manager := New(k8sClient)

	if err := manager.TryCreateForCluster(t.Context(), "cluster-a", "kcm-system"); err != nil {
		t.Fatalf("TryCreateForCluster failed: %v", err)
	}

	updated := new(cmv1.Certificate)
	if err := k8sClient.Get(t.Context(), types.NamespacedName{Name: existing.Name, Namespace: testIstioNamespace}, updated); err != nil {
		t.Fatal(err)
	}
	if updated.Spec.Duration == nil || updated.Spec.Duration.Duration != 90*24*time.Hour {
		t.Fatalf("expected 90d duration, got %+v", updated.Spec.Duration)
	}
	if updated.Spec.RenewBeforePercentage != nil {
		t.Fatalf("expected the legacy renewBeforePercentage to be removed, got %d", *updated.Spec.RenewBeforePercentage)
	}
	if updated.Spec.PrivateKey.RotationPolicy != cmv1.RotationPolicyAlways {
		t.Fatalf("expected RotationPolicyAlways, got %q", updated.Spec.PrivateKey.RotationPolicy)
	}
	if updated.Spec.PrivateKey.Size != 256 {
		t.Fatalf("expected existing key size 256 to be preserved, got %d", updated.Spec.PrivateKey.Size)
	}
	if updated.Spec.RevisionHistoryLimit == nil || *updated.Spec.RevisionHistoryLimit != 3 {
		t.Fatalf("expected unrelated RevisionHistoryLimit=3 to be preserved, got %+v", updated.Spec.RevisionHistoryLimit)
	}
	if updated.Labels[labels.ClusterNameLabel] != "cluster-a" || updated.Labels[labels.ClusterNamespaceLabel] != "kcm-system" {
		t.Fatalf("expected cluster labels to converge, got %+v", updated.Labels)
	}
}

func TestRenewManagedCertificateRequestsCertManagerIssuance(t *testing.T) {
	istio.IstioSystemNamespace = testIstioNamespace
	istio.IstioReleaseName = testIstioReleaseName
	root := testRootSecret(t, 365*24*time.Hour)
	certificate := &cmv1.Certificate{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "managed-intermediate",
			Namespace: istio.IstioSystemNamespace,
			Labels:    map[string]string{labels.ManagedByLabel: labels.ManagedByIstioOperator},
		},
		Spec: cmv1.CertificateSpec{
			IsCA:       true,
			SecretName: "managed-intermediate-secret",
			IssuerRef:  cmmetav1.ObjectReference{Name: istio.RootCAIssuerName(), Kind: "Issuer", Group: "cert-manager.io"},
		},
	}
	k8sClient := newCertManagerTestClient(t, root, certificate)
	manager := New(k8sClient)

	if err := manager.RenewManagedCertificate(t.Context(), certificate.Name); err != nil {
		t.Fatalf("managed certificate renewal request failed: %v", err)
	}
	updated := new(cmv1.Certificate)
	if err := k8sClient.Get(t.Context(), types.NamespacedName{Name: certificate.Name, Namespace: certificate.Namespace}, updated); err != nil {
		t.Fatal(err)
	}
	if !cmapiutil.CertificateHasCondition(updated, cmv1.CertificateCondition{
		Type:   cmv1.CertificateConditionIssuing,
		Status: cmmetav1.ConditionTrue,
	}) {
		t.Fatal("cert-manager issuance condition was not set")
	}
}

func TestRenewManagedCertificateAllowsSelfSignedRootRenewalWhenCurrentRootExpiring(t *testing.T) {
	istio.IstioSystemNamespace = testIstioNamespace
	istio.IstioReleaseName = testIstioReleaseName
	// Active root only has 30 days left, while the self-signed root Certificate requests 10 years.
	expiringRoot := testRootSecret(t, 30*24*time.Hour)
	rootCert := &cmv1.Certificate{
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
			Duration:   &metav1.Duration{Duration: 10 * 365 * 24 * time.Hour},
			SecretName: istio.StagedRootCASecretName(),
			IssuerRef:  cmmetav1.ObjectReference{Name: istio.IstioReleaseName + "-selfsigned-issuer", Kind: "Issuer"},
		},
	}
	k8sClient := newCertManagerTestClient(t, expiringRoot, rootCert)
	manager := New(k8sClient)

	if err := manager.RenewManagedCertificate(t.Context(), rootCert.Name); err != nil {
		t.Fatalf("expected self-signed root renewal to succeed when active root is expiring, got %v", err)
	}
	updated := new(cmv1.Certificate)
	if err := k8sClient.Get(t.Context(), types.NamespacedName{Name: rootCert.Name, Namespace: rootCert.Namespace}, updated); err != nil {
		t.Fatal(err)
	}
	if !cmapiutil.CertificateHasCondition(updated, cmv1.CertificateCondition{
		Type:   cmv1.CertificateConditionIssuing,
		Status: cmmetav1.ConditionTrue,
	}) {
		t.Fatal("expected Issuing=True on root Certificate")
	}
}

func TestRenewManagedCertificateLeavesExternalOwnershipUntouched(t *testing.T) {
	istio.IstioSystemNamespace = testIstioNamespace
	istio.IstioReleaseName = testIstioReleaseName
	root := testRootSecret(t, 365*24*time.Hour)
	certificate := &cmv1.Certificate{
		ObjectMeta: metav1.ObjectMeta{Name: "external-intermediate", Namespace: istio.IstioSystemNamespace},
		Spec: cmv1.CertificateSpec{
			IsCA:       true,
			SecretName: "external-intermediate-secret",
			IssuerRef:  cmmetav1.ObjectReference{Name: istio.RootCAIssuerName(), Kind: "Issuer", Group: "cert-manager.io"},
		},
	}
	k8sClient := newCertManagerTestClient(t, root, certificate)
	manager := New(k8sClient)

	if err := manager.RenewManagedCertificate(t.Context(), certificate.Name); err == nil {
		t.Fatal("expected external certificate ownership error")
	}
	updated := new(cmv1.Certificate)
	if err := k8sClient.Get(t.Context(), types.NamespacedName{Name: certificate.Name, Namespace: certificate.Namespace}, updated); err != nil {
		t.Fatal(err)
	}
	if cmapiutil.CertificateHasCondition(updated, cmv1.CertificateCondition{
		Type:   cmv1.CertificateConditionIssuing,
		Status: cmmetav1.ConditionTrue,
	}) {
		t.Fatal("external Certificate was modified")
	}
}

func TestTryDeletePreservesExternalCertificate(t *testing.T) {
	istio.IstioSystemNamespace = testIstioNamespace
	istio.IstioReleaseName = testIstioReleaseName
	oldRecorder := record.DefaultRecorder
	record.DefaultRecorder = new(events.FakeRecorder)
	t.Cleanup(func() { record.DefaultRecorder = oldRecorder })

	cases := []struct {
		name   string
		labels map[string]string
	}{
		{name: "no labels", labels: nil},
		{name: "managed by another controller", labels: map[string]string{labels.ManagedByLabel: "external-tool"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			certName := GetCertName("cluster-a", "kcm-system")
			externalCert := &cmv1.Certificate{
				ObjectMeta: metav1.ObjectMeta{
					Name:      certName,
					Namespace: testIstioNamespace,
					Labels:    tc.labels,
				},
				Spec: cmv1.CertificateSpec{
					IsCA:       true,
					SecretName: GetCASecretName("cluster-a", "kcm-system"),
					IssuerRef:  cmmetav1.ObjectReference{Name: istio.RootCAIssuerName()},
				},
			}
			k8sClient := newCertManagerTestClient(t, externalCert)
			manager := New(k8sClient)

			req := ctrl.Request{NamespacedName: types.NamespacedName{Name: "cluster-a", Namespace: "kcm-system"}}
			if err := manager.TryDelete(t.Context(), req); err != nil {
				t.Fatalf("TryDelete returned error: %v", err)
			}

			got := new(cmv1.Certificate)
			if err := k8sClient.Get(t.Context(), types.NamespacedName{Name: certName, Namespace: testIstioNamespace}, got); err != nil {
				t.Fatalf("expected externally owned Certificate to be preserved, got err=%v", err)
			}
		})
	}
}

func TestTryDeleteDeletesOperatorManagedCertificates(t *testing.T) {
	istio.IstioSystemNamespace = testIstioNamespace
	istio.IstioReleaseName = testIstioReleaseName
	oldRecorder := record.DefaultRecorder
	record.DefaultRecorder = new(events.FakeRecorder)
	t.Cleanup(func() { record.DefaultRecorder = oldRecorder })

	certName := GetCertName("cluster-a", "kcm-system")
	legacyName := getDeprecatedCertName("cluster-a", "kcm-system")
	managedCert := &cmv1.Certificate{
		ObjectMeta: metav1.ObjectMeta{
			Name:      certName,
			Namespace: testIstioNamespace,
			Labels:    map[string]string{labels.ManagedByLabel: labels.ManagedByIstioOperator},
		},
		Spec: cmv1.CertificateSpec{
			IsCA:       true,
			SecretName: GetCASecretName("cluster-a", "kcm-system"),
			IssuerRef:  cmmetav1.ObjectReference{Name: istio.RootCAIssuerName()},
		},
	}
	legacyCert := &cmv1.Certificate{
		ObjectMeta: metav1.ObjectMeta{
			Name:      legacyName,
			Namespace: testIstioNamespace,
			Labels:    map[string]string{labels.ManagedByLabel: labels.ManagedByIstioOperator},
		},
		Spec: cmv1.CertificateSpec{
			IsCA:       true,
			SecretName: legacyName,
			IssuerRef:  cmmetav1.ObjectReference{Name: istio.RootCAIssuerName()},
		},
	}
	k8sClient := newCertManagerTestClient(t, managedCert, legacyCert)
	manager := New(k8sClient)

	req := ctrl.Request{NamespacedName: types.NamespacedName{Name: "cluster-a", Namespace: "kcm-system"}}
	if err := manager.TryDelete(t.Context(), req); err != nil {
		t.Fatalf("TryDelete returned error: %v", err)
	}

	for _, name := range []string{certName, legacyName} {
		err := k8sClient.Get(t.Context(), types.NamespacedName{Name: name, Namespace: testIstioNamespace}, new(cmv1.Certificate))
		if !apierrors.IsNotFound(err) {
			t.Fatalf("expected operator-managed Certificate %q to be deleted, got err=%v", name, err)
		}
	}
}

func TestTryDeleteReturnsDeprecatedCertificateDeletionError(t *testing.T) {
	istio.IstioSystemNamespace = testIstioNamespace
	istio.IstioReleaseName = testIstioReleaseName
	oldRecorder := record.DefaultRecorder
	record.DefaultRecorder = new(events.FakeRecorder)
	t.Cleanup(func() { record.DefaultRecorder = oldRecorder })

	legacyName := getDeprecatedCertName("cluster-a", "kcm-system")
	legacyCert := &cmv1.Certificate{
		ObjectMeta: metav1.ObjectMeta{
			Name:      legacyName,
			Namespace: testIstioNamespace,
			Labels:    map[string]string{labels.ManagedByLabel: labels.ManagedByIstioOperator},
		},
		Spec: cmv1.CertificateSpec{
			IsCA:       true,
			SecretName: legacyName,
			IssuerRef:  cmmetav1.ObjectReference{Name: istio.RootCAIssuerName()},
		},
	}

	scheme := runtime.NewScheme()
	if err := k8sscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := cmv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	injectedErr := stderrors.New("transient apiserver error")
	k8sClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(legacyCert).
		WithInterceptorFuncs(interceptor.Funcs{
			Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				if obj.GetName() == legacyName {
					return injectedErr
				}
				return c.Delete(ctx, obj, opts...)
			},
		}).
		Build()

	manager := New(k8sClient)
	req := ctrl.Request{NamespacedName: types.NamespacedName{Name: "cluster-a", Namespace: "kcm-system"}}
	err := manager.TryDelete(t.Context(), req)
	if !stderrors.Is(err, injectedErr) {
		t.Fatalf("expected TryDelete to return deprecated deletion error %v, got %v", injectedErr, err)
	}
}

func newCertManagerTestClient(t *testing.T, objects ...client.Object) client.Client {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := k8sscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := cmv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	return fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&cmv1.Certificate{}).
		WithObjects(objects...).
		Build()
}

func testRootSecret(t *testing.T, lifetime time.Duration) *corev1.Secret {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(now.UnixNano()),
		Subject:               pkix.Name{CommonName: "test root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(lifetime),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	privateKeyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: istio.RootCASecretName(), Namespace: testIstioNamespace},
		Type:       corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey:       pem.EncodeToMemory(&pem.Block{Type: certificatePEMBlockType, Bytes: der}),
			corev1.TLSPrivateKeyKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKeyDER}),
		},
	}
}
