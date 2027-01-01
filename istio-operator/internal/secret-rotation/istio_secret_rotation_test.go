package secretrotation

import (
	"slices"
	"testing"

	kcmv1beta1 "github.com/K0rdent/kcm/api/v1beta1"
	"github.com/k0rdent/istio/istio-operator/internal/k8s"
	label "github.com/k0rdent/istio/istio-operator/internal/labels"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestGetIstioClustersOnlySelectsExpectedRoleValues(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := kcmv1beta1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}

	clusters := []*kcmv1beta1.ClusterDeployment{
		{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "member-cluster",
				Namespace: "kcm-system",
				Labels:    map[string]string{label.IstioRoleLabel: label.IstioRoleLabelMemberValue},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "child-cluster",
				Namespace: "kcm-system",
				Labels:    map[string]string{label.IstioRoleLabel: label.IstioRoleLabelChildValue},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "empty-role-cluster",
				Namespace: "kcm-system",
				Labels:    map[string]string{label.IstioRoleLabel: ""},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "unsupported-role-cluster",
				Namespace: "kcm-system",
				Labels:    map[string]string{label.IstioRoleLabel: "none"},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "unlabeled-cluster",
				Namespace: "kcm-system",
			},
		},
	}

	builder := fake.NewClientBuilder().WithScheme(scheme)
	for _, cd := range clusters {
		builder = builder.WithObjects(cd)
	}

	m := &Manager{
		kubeClient: &k8s.KubeClient{Client: builder.Build()},
	}

	got, err := m.getIstioClusters(t.Context())
	if err != nil {
		t.Fatalf("getIstioClusters failed: %v", err)
	}

	var names []string
	for _, cd := range got {
		names = append(names, cd.Name)
	}
	slices.Sort(names)

	want := []string{"child-cluster", "member-cluster"}
	if !slices.Equal(names, want) {
		t.Fatalf("getIstioClusters() returned %v, want %v", names, want)
	}
}
