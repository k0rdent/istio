package multicluster

import (
	"context"
	"strings"
	"testing"

	kcmv1beta1 "github.com/K0rdent/kcm/api/v1beta1"
	"github.com/k0rdent/istio/istio-operator/internal/controller/istio"
	"github.com/k0rdent/istio/istio-operator/internal/controller/istio/cert"
	"github.com/k0rdent/istio/istio-operator/internal/controller/record"
	"github.com/k0rdent/istio/istio-operator/internal/labels"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	k8sscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestTryCreate_CreatesMCSWhenNotExists(t *testing.T) {
	setupTest(t, "1.0.0")

	cd := newClusterDeployment()
	c := newFakeClient(t)
	manager := New(c)

	if err := manager.TryCreate(context.Background(), cd); err != nil {
		t.Fatalf("TryCreate returned error: %v", err)
	}

	mcs := &kcmv1beta1.MultiClusterService{}
	if err := c.Get(context.Background(), types.NamespacedName{
		Name: MultiClusterServiceName(cd.Name, cd.Namespace),
	}, mcs); err != nil {
		t.Fatalf("MCS was not created: %v", err)
	}

	if got := mcs.Labels[labels.K0rdentIstioVersionLabel]; got != "1.0.0" {
		t.Errorf("expected version label %q, got %q", "1.0.0", got)
	}
}

func TestTryCreate_UpdatesMCSWhenVersionChanges(t *testing.T) {
	setupTest(t, "1.0.0")

	cd := newClusterDeployment()

	// Pre-create MCS with old version label.
	existingMCS := &kcmv1beta1.MultiClusterService{
		ObjectMeta: metav1.ObjectMeta{
			Name: MultiClusterServiceName(cd.Name, cd.Namespace),
			Labels: map[string]string{
				labels.K0rdentIstioVersionLabel: "1.0.0",
			},
		},
	}
	c := newFakeClient(t, existingMCS)
	manager := New(c)

	// Simulate a version upgrade.
	istio.ReleaseVersion = "1.1.0"

	if err := manager.TryCreate(context.Background(), cd); err != nil {
		t.Fatalf("TryCreate returned error: %v", err)
	}

	mcs := &kcmv1beta1.MultiClusterService{}
	if err := c.Get(context.Background(), types.NamespacedName{
		Name: MultiClusterServiceName(cd.Name, cd.Namespace),
	}, mcs); err != nil {
		t.Fatalf("failed to get MCS: %v", err)
	}

	if got := mcs.Labels[labels.K0rdentIstioVersionLabel]; got != "1.1.0" {
		t.Errorf("expected updated version label %q, got %q", "1.1.0", got)
	}
}

func TestTryCreate_SkipsUpdateWhenVersionUnchanged(t *testing.T) {
	setupTest(t, "1.0.0")

	cd := newClusterDeployment()
	c := newFakeClient(t)
	manager := New(c)
	if err := manager.TryCreate(t.Context(), cd); err != nil {
		t.Fatal(err)
	}
	initialVersion := getMCS(t, c, cd).ResourceVersion

	if err := manager.TryCreate(t.Context(), cd); err != nil {
		t.Fatalf("TryCreate returned error: %v", err)
	}

	if got := getMCS(t, c, cd).ResourceVersion; got != initialVersion {
		t.Errorf("expected ResourceVersion %q (no update), got %q", initialVersion, got)
	}
}

func TestTryCreate_SequentialVersionUpgrades(t *testing.T) {
	versions := []string{"1.0.0", "1.1.0", "2.0.0", "2.1.0"}

	cd := newClusterDeployment()
	c := newFakeClient(t)
	manager := New(c)

	for _, version := range versions {
		setupTest(t, version)

		if err := manager.TryCreate(context.Background(), cd); err != nil {
			t.Fatalf("TryCreate returned error at version %s: %v", version, err)
		}

		mcs := &kcmv1beta1.MultiClusterService{}
		if err := c.Get(context.Background(), types.NamespacedName{
			Name: MultiClusterServiceName(cd.Name, cd.Namespace),
		}, mcs); err != nil {
			t.Fatalf("failed to get MCS at version %s: %v", version, err)
		}

		if got := mcs.Labels[labels.K0rdentIstioVersionLabel]; got != version {
			t.Errorf("version %s: expected label %q, got %q", version, version, got)
		}
	}
}

// setupTest initialises shared global state required by the manager under test.
func setupTest(t *testing.T, releaseVersion string) {
	t.Helper()
	record.DefaultRecorder = events.NewFakeRecorder(16)
	istio.IstioSystemNamespace = "istio-system"
	istio.IstioReleaseName = "test-istio"
	istio.ReleaseVersion = releaseVersion
}

func newClusterDeployment() *kcmv1beta1.ClusterDeployment {
	return &kcmv1beta1.ClusterDeployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "cluster-a",
			Namespace: "default",
			Labels: map[string]string{
				labels.IstioRoleLabel: labels.IstioRoleLabelMemberValue,
			},
		},
		Spec: kcmv1beta1.ClusterDeploymentSpec{
			Template:   "test-template",
			Credential: "test-credential",
		},
	}
}

func newFakeClient(t *testing.T, objects ...client.Object) client.Client {
	t.Helper()

	s := runtime.NewScheme()
	if err := k8sscheme.AddToScheme(s); err != nil {
		t.Fatalf("failed to add core scheme: %v", err)
	}
	if err := kcmv1beta1.AddToScheme(s); err != nil {
		t.Fatalf("failed to add kcm scheme: %v", err)
	}

	cd := newClusterDeployment()
	objects = append(objects,
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: RootBundleSecretName, Namespace: istio.IstioSystemNamespace},
			Data:       map[string][]byte{"root-cert.pem": []byte("test root certificate")},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: cert.GetCASecretName(cd.Name, cd.Namespace), Namespace: istio.IstioSystemNamespace},
			Data:       map[string][]byte{corev1.TLSCertKey: []byte("test intermediate certificate")},
		},
	)

	return fake.NewClientBuilder().
		WithScheme(s).
		WithObjects(objects...).
		WithStatusSubresource(&kcmv1beta1.MultiClusterService{}).
		Build()
}

const (
	testMesh      = "tenant-a"
	otherTestMesh = "tenant-b"
)

func getMCS(t *testing.T, c client.Client, cd *kcmv1beta1.ClusterDeployment) *kcmv1beta1.MultiClusterService {
	t.Helper()
	mcs := &kcmv1beta1.MultiClusterService{}
	if err := c.Get(context.Background(), types.NamespacedName{
		Name: MultiClusterServiceName(cd.Name, cd.Namespace),
	}, mcs); err != nil {
		t.Fatalf("failed to get MCS: %v", err)
	}
	return mcs
}

func remoteSecretValues(t *testing.T, mcs *kcmv1beta1.MultiClusterService) string {
	t.Helper()
	if len(mcs.Spec.ServiceSpec.Services) == 0 {
		t.Fatalf("MCS has no services")
	}
	return mcs.Spec.ServiceSpec.Services[0].Values
}

func hasDoesNotExistMeshExpression(mcs *kcmv1beta1.MultiClusterService) bool {
	for _, e := range mcs.Spec.ClusterSelector.MatchExpressions {
		if e.Key == labels.IstioMeshLabel && e.Operator == metav1.LabelSelectorOpDoesNotExist {
			return true
		}
	}
	return false
}

func TestTryCreate_NoMeshLabelScopesRemoteSecretToSelf(t *testing.T) {
	setupTest(t, "1.0.0")
	cd := newClusterDeployment()
	c := newFakeClient(t)

	if err := New(c).TryCreate(context.Background(), cd); err != nil {
		t.Fatalf("TryCreate returned error: %v", err)
	}

	mcs := getMCS(t, c, cd)
	if !hasDoesNotExistMeshExpression(mcs) {
		t.Errorf("expected DoesNotExist mesh selector, got %+v", mcs.Spec.ClusterSelector)
	}
	values := remoteSecretValues(t, mcs)
	if !strings.Contains(values, `(eq .Cluster.metadata.name "cluster-a")`) {
		t.Errorf("expected remote secret propagation to be scoped to the cluster itself, got:\n%s", values)
	}
}

func TestTryCreate_MeshLabelPropagatesRemoteSecretToMesh(t *testing.T) {
	setupTest(t, "1.0.0")
	cd := newClusterDeployment()
	cd.Labels[labels.IstioMeshLabel] = testMesh
	c := newFakeClient(t)

	if err := New(c).TryCreate(context.Background(), cd); err != nil {
		t.Fatalf("TryCreate returned error: %v", err)
	}

	mcs := getMCS(t, c, cd)
	if got := mcs.Spec.ClusterSelector.MatchLabels[labels.IstioMeshLabel]; got != testMesh {
		t.Errorf("expected mesh selector %q, got %q", testMesh, got)
	}
	if hasDoesNotExistMeshExpression(mcs) {
		t.Errorf("unexpected DoesNotExist mesh selector")
	}
	if values := remoteSecretValues(t, mcs); strings.Contains(values, "$eligible") {
		t.Errorf("expected unscoped remote secret propagation, got:\n%s", values)
	}
}

func TestTryCreate_UpdatesMCSWhenMeshLabelChanges(t *testing.T) {
	setupTest(t, "1.0.0")
	cd := newClusterDeployment()
	c := newFakeClient(t)
	manager := New(c)

	steps := []struct {
		name string
		mesh string
	}{
		{"no mesh", ""},
		{"mesh added", testMesh},
		{"mesh changed", otherTestMesh},
		{"mesh removed", ""},
	}

	for _, step := range steps {
		if step.mesh == "" {
			delete(cd.Labels, labels.IstioMeshLabel)
		} else {
			cd.Labels[labels.IstioMeshLabel] = step.mesh
		}

		if err := manager.TryCreate(context.Background(), cd); err != nil {
			t.Fatalf("%s: TryCreate returned error: %v", step.name, err)
		}

		mcs := getMCS(t, c, cd)
		got := mcs.Spec.ClusterSelector.MatchLabels[labels.IstioMeshLabel]
		if got != step.mesh {
			t.Errorf("%s: expected mesh selector %q, got %q", step.name, step.mesh, got)
		}
		if (step.mesh == "") != hasDoesNotExistMeshExpression(mcs) {
			t.Errorf("%s: unexpected DoesNotExist expression state: %+v", step.name, mcs.Spec.ClusterSelector)
		}
	}
}

func TestTryCreate_UpdatesLegacyMCSWithoutSpecHash(t *testing.T) {
	setupTest(t, "1.0.0")
	cd := newClusterDeployment()
	cd.Labels[labels.IstioMeshLabel] = testMesh

	// MCS created by an older operator version: same release version, no spec hash, wide selector.
	legacy := &kcmv1beta1.MultiClusterService{
		ObjectMeta: metav1.ObjectMeta{
			Name: MultiClusterServiceName(cd.Name, cd.Namespace),
			Labels: map[string]string{
				labels.K0rdentIstioVersionLabel: "1.0.0",
			},
		},
		Spec: kcmv1beta1.MultiClusterServiceSpec{
			ClusterSelector: metav1.LabelSelector{
				MatchLabels: map[string]string{labels.IstioRoleLabel: labels.IstioRoleLabelMemberValue},
				MatchExpressions: []metav1.LabelSelectorRequirement{
					{Key: labels.IstioMeshLabel, Operator: metav1.LabelSelectorOpDoesNotExist},
				},
			},
		},
	}

	c := newFakeClient(t, legacy)

	if err := New(c).TryCreate(context.Background(), cd); err != nil {
		t.Fatalf("TryCreate returned error: %v", err)
	}

	mcs := getMCS(t, c, cd)
	if got := mcs.Spec.ClusterSelector.MatchLabels[labels.IstioMeshLabel]; got != testMesh {
		t.Errorf("expected mesh selector %q, got %q", testMesh, got)
	}
	if hasDoesNotExistMeshExpression(mcs) {
		t.Errorf("expected DoesNotExist expression to be removed")
	}
	if mcs.Annotations[SpecHashAnnotation] == "" {
		t.Errorf("expected spec hash annotation to be set")
	}
}

func TestRootBundleHandoffPreservesClaimsUntilBothMembersAreReady(t *testing.T) {
	setupTest(t, "1.0.0")
	a := newClusterDeployment()
	a.Labels[labels.IstioMeshLabel] = testMesh
	b := a.DeepCopy()
	b.Name = "cluster-b"
	c := newFakeClient(t, a, b, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: cert.GetCASecretName(b.Name, b.Namespace), Namespace: istio.IstioSystemNamespace},
		Data:       map[string][]byte{corev1.TLSCertKey: []byte("second intermediate")},
	})
	ctx := t.Context()
	manager := New(c)
	if err := manager.ReconcileRootBundle(ctx, "root-v1"); err != nil {
		t.Fatal(err)
	}
	bundle := getRootBundleMCS(t, c)
	if bundle.Spec.ServiceSpec.Priority <= 100 { //nolint:staticcheck // Verify legacy precedence behavior.
		t.Fatal("shared MCS must take precedence over legacy claims")
	}
	for _, cd := range []*kcmv1beta1.ClusterDeployment{a, b} {
		legacy := manager.generateMultiClusterService(cd)
		legacy.Annotations = map[string]string{RootBundleHashAnnotation: "root-v1", "test-checkpoint": "preserve"}
		legacy.Spec.ServiceSpec.Services = append(legacy.Spec.ServiceSpec.Services, bundle.Spec.ServiceSpec.Services...)
		legacy.Spec.ServiceSpec.TemplateResourceRefs = append(legacy.Spec.ServiceSpec.TemplateResourceRefs, bundle.Spec.ServiceSpec.TemplateResourceRefs...) //nolint:staticcheck // Exercise legacy handoff behavior.
		if err := c.Create(ctx, legacy); err != nil {
			t.Fatal(err)
		}
	}
	markDeployed(t, c, bundle, a)
	for _, cd := range []*kcmv1beta1.ClusterDeployment{a, b} {
		if err := manager.TryCreate(ctx, cd); err == nil || !strings.Contains(err.Error(), b.Name) {
			t.Fatalf("expected to wait for %s, got %v", b.Name, err)
		}
		if got := getMCS(t, c, cd).Spec.ServiceSpec.Services; len(got) != 3 {
			t.Fatalf("claim removed before handoff: %v", got)
		}
	}

	markDeployed(t, c, bundle, a, b)
	for _, cd := range []*kcmv1beta1.ClusterDeployment{a, b} {
		if err := manager.TryCreate(ctx, cd); err != nil {
			t.Fatal(err)
		}
		mcs := getMCS(t, c, cd)
		if mcs.Annotations["test-checkpoint"] != "preserve" || mcs.Annotations[RootBundleHashAnnotation] != "" {
			t.Errorf("unexpected annotations after handoff: %v", mcs.Annotations)
		}
		if got := mcs.Spec.ServiceSpec.Services; len(got) != 2 {
			t.Errorf("expected only discovery and CA services after handoff: %v", got)
		}
		if got := mcs.Spec.ServiceSpec.TemplateResourceRefs; len(got) != 2 { //nolint:staticcheck // Verify legacy source refs are preserved during handoff.
			t.Errorf("expected only discovery and CA source refs after handoff: %v", got)
		}
	}
}

func TestIsDeployedRequiresBothRevisionsOnTheTarget(t *testing.T) {
	setupTest(t, "1.0.0")
	cd := newClusterDeployment()
	c := newFakeClient(t)
	manager := New(c)
	ctx := t.Context()
	if err := manager.TryCreate(ctx, cd); err != nil {
		t.Fatal(err)
	}
	if err := manager.ReconcileRootBundle(ctx, "root-v1"); err != nil {
		t.Fatal(err)
	}
	bundle := getRootBundleMCS(t, c)
	caMCS := getMCS(t, c, cd)
	assertDeployed := func(revision string, want bool) {
		t.Helper()
		if got, err := manager.IsDeployed(ctx, cd, revision); err != nil || got != want {
			t.Fatalf("IsDeployed(%q) = %v, %v; want %v", revision, got, err, want)
		}
	}

	markDeployed(t, c, bundle, cd)
	assertDeployed("root-v1", false) // The intermediate has not been delivered.
	markDeployed(t, c, caMCS, cd)
	assertDeployed("root-v1", true)
	assertDeployed("root-v2", false)

	if err := manager.ReconcileRootBundle(ctx, "root-v2"); err != nil {
		t.Fatal(err)
	}
	updated := getRootBundleMCS(t, c)
	if updated.Spec.ServiceSpec.Services[0].Values == bundle.Spec.ServiceSpec.Services[0].Values {
		t.Fatal("a root bundle revision must change the spec, not just the annotations")
	}
	markDeployed(t, c, updated, cd)
	assertDeployed("root-v2", true)

	ca := new(corev1.Secret)
	if err := c.Get(ctx, types.NamespacedName{Name: cert.GetCASecretName(cd.Name, cd.Namespace), Namespace: istio.IstioSystemNamespace}, ca); err != nil {
		t.Fatal(err)
	}
	ca.Data[corev1.TLSCertKey] = []byte("renewed intermediate")
	if err := c.Update(ctx, ca); err != nil {
		t.Fatal(err)
	}
	assertDeployed("root-v2", false) // The MCS still references the old CA revision.
}

func getRootBundleMCS(t *testing.T, c client.Client) *kcmv1beta1.MultiClusterService {
	t.Helper()
	mcs := new(kcmv1beta1.MultiClusterService)
	if err := c.Get(t.Context(), types.NamespacedName{Name: RootBundleMultiClusterServiceName}, mcs); err != nil {
		t.Fatal(err)
	}
	return mcs
}

func markDeployed(t *testing.T, c client.Client, mcs *kcmv1beta1.MultiClusterService, clusters ...*kcmv1beta1.ClusterDeployment) {
	t.Helper()
	mcs.Status.ObservedGeneration = mcs.Generation
	mcs.Status.MatchingClusters = nil
	for _, cd := range clusters {
		mcs.Status.MatchingClusters = append(mcs.Status.MatchingClusters, kcmv1beta1.MatchingCluster{
			ObjectReference: &corev1.ObjectReference{Name: cd.Name, Namespace: cd.Namespace},
			Deployed:        true,
		})
	}
	if err := c.Status().Update(t.Context(), mcs); err != nil {
		t.Fatal(err)
	}
}
