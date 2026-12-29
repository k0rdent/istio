package remotesecret

import (
	"context"
	"strings"
	"testing"
	"time"

	kcmv1beta1 "github.com/K0rdent/kcm/api/v1beta1"
	"github.com/k0rdent/istio/istio-operator/internal/controller/istio"
	"github.com/k0rdent/istio/istio-operator/internal/controller/record"
	"github.com/k0rdent/istio/istio-operator/internal/k8s"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	k8sscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

const testIstioSystemNamespace = "istio-system"

func TestTryCreateUsesClusterDeploymentNamespaceSecret(t *testing.T) {
	record.DefaultRecorder = events.NewFakeRecorder(16)
	istio.IstioSystemNamespace = testIstioSystemNamespace

	cd := readyClusterDeployment("tenant-a", "member-a", "member-a")
	credential := &kcmv1beta1.Credential{
		ObjectMeta: metav1.ObjectMeta{Name: "member-a", Namespace: "tenant-a"},
		Spec:       kcmv1beta1.CredentialSpec{},
	}

	tenantSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "member-a-kubeconfig", Namespace: "tenant-a"},
		Data:       map[string][]byte{"value": []byte("tenant-kubeconfig")},
	}

	defaultSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "member-a-kubeconfig", Namespace: k8s.DefaultKCMSystemNamespace},
		Data:       map[string][]byte{"value": []byte("default-kubeconfig")},
	}

	c := newFakeClient(t, credential, tenantSecret, defaultSecret)
	manager := NewFakeManager(c)

	err := manager.TryCreate(context.Background(), cd, CreateOptions{})
	if err != nil {
		t.Fatalf("TryCreate returned error: %v", err)
	}

	created := &corev1.Secret{}
	err = c.Get(context.Background(), client.ObjectKey{
		Name:      GetRemoteSecretName(cd.Name, cd.Namespace),
		Namespace: istio.IstioSystemNamespace,
	}, created)
	if err != nil {
		t.Fatalf("failed to get created remote secret: %v", err)
	}
}

func TestTryCreateFailsWhenSecretMissingInClusterDeploymentNamespace(t *testing.T) {
	record.DefaultRecorder = events.NewFakeRecorder(16)
	istio.IstioSystemNamespace = testIstioSystemNamespace

	cd := readyClusterDeployment("tenant-b", "member-b", "member-b")
	credential := &kcmv1beta1.Credential{
		ObjectMeta: metav1.ObjectMeta{Name: "member-b", Namespace: "tenant-b"},
		Spec:       kcmv1beta1.CredentialSpec{},
	}

	onlyDefaultSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "member-b-kubeconfig", Namespace: k8s.DefaultKCMSystemNamespace},
		Data:       map[string][]byte{"value": []byte("default-kubeconfig")},
	}

	c := newFakeClient(t, credential, onlyDefaultSecret)
	manager := NewFakeManager(c)

	err := manager.TryCreate(context.Background(), cd, CreateOptions{})
	if err == nil {
		t.Fatalf("expected TryCreate to fail when kubeconfig is missing in ClusterDeployment namespace")
	}

	if !strings.Contains(err.Error(), "failed to get kubeconfig from secret") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestTryCreateReplacesStaleRemoteSecretOnUIDMismatch(t *testing.T) {
	record.DefaultRecorder = events.NewFakeRecorder(16)
	istio.IstioSystemNamespace = testIstioSystemNamespace

	cd := readyClusterDeployment("tenant-a", "member-a", "member-a")
	cd.UID = types.UID("new-uid")

	credential := &kcmv1beta1.Credential{
		ObjectMeta: metav1.ObjectMeta{Name: "member-a", Namespace: "tenant-a"},
	}
	kubeconfigSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "member-a-kubeconfig", Namespace: "tenant-a"},
		Data:       map[string][]byte{"value": []byte("new-kubeconfig")},
	}
	staleSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      GetRemoteSecretName(cd.Name, cd.Namespace),
			Namespace: istio.IstioSystemNamespace,
			Annotations: map[string]string{
				clusterDeploymentUIDAnnotationKey: "old-uid",
			},
		},
		Data: map[string][]byte{"value": []byte("stale-value")},
	}

	c := newFakeClient(t, credential, kubeconfigSecret, staleSecret)
	manager := NewFakeManager(c)

	if err := manager.TryCreate(context.Background(), cd, CreateOptions{}); err != nil {
		t.Fatalf("TryCreate returned error: %v", err)
	}

	got := &corev1.Secret{}
	if err := c.Get(context.Background(), client.ObjectKey{
		Name:      GetRemoteSecretName(cd.Name, cd.Namespace),
		Namespace: istio.IstioSystemNamespace,
	}, got); err != nil {
		t.Fatalf("failed to get remote secret: %v", err)
	}

	if string(got.Data["value"]) == "stale-value" {
		t.Fatalf("expected stale remote secret to be replaced, still got stale-value")
	}
	if got.Annotations[clusterDeploymentUIDAnnotationKey] != "new-uid" {
		t.Fatalf("expected cluster-deployment-uid annotation %q, got %q", "new-uid", got.Annotations[clusterDeploymentUIDAnnotationKey])
	}
}

func TestTryCreateReplacesLegacyRemoteSecretWithoutUIDAnnotation(t *testing.T) {
	record.DefaultRecorder = events.NewFakeRecorder(16)
	istio.IstioSystemNamespace = testIstioSystemNamespace

	cd := readyClusterDeployment("tenant-a", "member-a", "member-a")
	cd.UID = types.UID("new-uid")

	credential := &kcmv1beta1.Credential{
		ObjectMeta: metav1.ObjectMeta{Name: "member-a", Namespace: "tenant-a"},
	}
	kubeconfigSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "member-a-kubeconfig", Namespace: "tenant-a"},
		Data:       map[string][]byte{"value": []byte("new-kubeconfig")},
	}
	legacySecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      GetRemoteSecretName(cd.Name, cd.Namespace),
			Namespace: istio.IstioSystemNamespace,
		},
		Data: map[string][]byte{"value": []byte("legacy-value")},
	}

	c := newFakeClient(t, credential, kubeconfigSecret, legacySecret)
	manager := NewFakeManager(c)

	if err := manager.TryCreate(context.Background(), cd, CreateOptions{}); err != nil {
		t.Fatalf("TryCreate returned error: %v", err)
	}

	got := &corev1.Secret{}
	if err := c.Get(context.Background(), client.ObjectKey{
		Name:      GetRemoteSecretName(cd.Name, cd.Namespace),
		Namespace: istio.IstioSystemNamespace,
	}, got); err != nil {
		t.Fatalf("failed to get remote secret: %v", err)
	}

	if string(got.Data["value"]) == "legacy-value" {
		t.Fatalf("expected legacy remote secret without UID annotation to be replaced")
	}
	if got.Annotations[clusterDeploymentUIDAnnotationKey] != "new-uid" {
		t.Fatalf("expected cluster-deployment-uid annotation %q, got %q", "new-uid", got.Annotations[clusterDeploymentUIDAnnotationKey])
	}
}

func TestTryCreateSkipsWhenRemoteSecretMatchesUID(t *testing.T) {
	record.DefaultRecorder = events.NewFakeRecorder(16)
	istio.IstioSystemNamespace = testIstioSystemNamespace

	cd := readyClusterDeployment("tenant-a", "member-a", "member-a")
	cd.UID = types.UID("same-uid")

	existingSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      GetRemoteSecretName(cd.Name, cd.Namespace),
			Namespace: istio.IstioSystemNamespace,
			Annotations: map[string]string{
				clusterDeploymentUIDAnnotationKey: "same-uid",
			},
		},
		Data: map[string][]byte{"value": []byte("existing-value")},
	}

	c := newFakeClient(t, existingSecret)
	manager := NewFakeManager(c)

	if err := manager.TryCreate(context.Background(), cd, CreateOptions{}); err != nil {
		t.Fatalf("TryCreate returned error: %v", err)
	}

	got := &corev1.Secret{}
	if err := c.Get(context.Background(), client.ObjectKey{
		Name:      GetRemoteSecretName(cd.Name, cd.Namespace),
		Namespace: istio.IstioSystemNamespace,
	}, got); err != nil {
		t.Fatalf("failed to get remote secret: %v", err)
	}

	if string(got.Data["value"]) != "existing-value" {
		t.Fatalf("expected existing remote secret to be preserved, got %q", string(got.Data["value"]))
	}
}

func TestTryCreateSkipsExistingSecretWhenClusterDeploymentHasNoUID(t *testing.T) {
	record.DefaultRecorder = events.NewFakeRecorder(16)
	istio.IstioSystemNamespace = testIstioSystemNamespace

	cd := readyClusterDeployment("tenant-a", "member-a", "member-a")

	existingSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      GetRemoteSecretName(cd.Name, cd.Namespace),
			Namespace: istio.IstioSystemNamespace,
		},
		Data: map[string][]byte{"value": []byte("existing-value")},
	}

	c := newFakeClient(t, existingSecret)
	manager := NewFakeManager(c)

	if err := manager.TryCreate(context.Background(), cd, CreateOptions{}); err != nil {
		t.Fatalf("TryCreate returned error: %v", err)
	}

	got := &corev1.Secret{}
	if err := c.Get(context.Background(), client.ObjectKey{
		Name:      GetRemoteSecretName(cd.Name, cd.Namespace),
		Namespace: istio.IstioSystemNamespace,
	}, got); err != nil {
		t.Fatalf("failed to get remote secret: %v", err)
	}

	if string(got.Data["value"]) != "existing-value" {
		t.Fatalf("expected existing remote secret to be preserved when UID is empty, got %q", string(got.Data["value"]))
	}
}

func readyClusterDeployment(namespace, name, credential string) *kcmv1beta1.ClusterDeployment {
	return &kcmv1beta1.ClusterDeployment{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Spec: kcmv1beta1.ClusterDeploymentSpec{
			Template:   "aws-cluster-template",
			Credential: credential,
		},
		Status: kcmv1beta1.ClusterDeploymentStatus{
			Conditions: []metav1.Condition{
				{
					Type:               kcmv1beta1.ReadyCondition,
					Status:             metav1.ConditionTrue,
					LastTransitionTime: metav1.Time{Time: time.Now()},
				},
				{
					Type:               kcmv1beta1.CAPIClusterSummaryCondition,
					Status:             metav1.ConditionTrue,
					LastTransitionTime: metav1.Time{Time: time.Now()},
				},
			},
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

	return fake.NewClientBuilder().WithScheme(s).WithObjects(objects...).Build()
}
