package controller

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"testing"
	"time"

	kcmv1beta1 "github.com/K0rdent/kcm/api/v1beta1"
	cmv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	"github.com/k0rdent/istio/istio-operator/internal/controller/istio"
	"github.com/k0rdent/istio/istio-operator/internal/controller/istio/cert"
	"github.com/k0rdent/istio/istio-operator/internal/controller/istio/multicluster"
	remotesecret "github.com/k0rdent/istio/istio-operator/internal/controller/istio/remote-secret"
	"github.com/k0rdent/istio/istio-operator/internal/k8s"
	"github.com/k0rdent/istio/istio-operator/internal/labels"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

const secretName = "test-istio-cd-kubeconfig"
const clusterDeploymentName = "test-istio-cd"

var _ = Describe("ClusterDeployment Controller", func() {
	Context("When reconciling a resource", func() {
		ctx := context.Background()

		istio.IstioSystemNamespace = testIstioSystemNamespace
		istio.IstioReleaseName = testIstioReleaseName

		remoteSecretNamespacedName := types.NamespacedName{
			Name:      remotesecret.GetRemoteSecretName(clusterDeploymentName, DefaultNamespace),
			Namespace: istio.IstioSystemNamespace,
		}

		clusterCertificateNamespacedName := types.NamespacedName{
			Name:      cert.GetCertName(clusterDeploymentName, DefaultNamespace),
			Namespace: istio.IstioSystemNamespace,
		}

		clusterDeploymentReconciler := &ClusterDeploymentReconciler{}

		clusterDeploymentNamespacedName := types.NamespacedName{
			Name:      clusterDeploymentName,
			Namespace: DefaultNamespace,
		}

		clusterDeploymentLabels := map[string]string{
			labels.IstioRoleLabel: labels.IstioRoleLabelMemberValue,
		}

		clusterDeploymentAnnotations := map[string]string{}

		createClusterDeployment := func(
			name string,
			namespace string,
			labels map[string]string,
			annotations map[string]string,
		) {
			clusterDeployment := &kcmv1beta1.ClusterDeployment{
				ObjectMeta: metav1.ObjectMeta{
					Name:        name,
					Namespace:   namespace,
					Labels:      labels,
					Annotations: annotations,
				},
				Spec: kcmv1beta1.ClusterDeploymentSpec{
					Template:   "aws-cluster-template",
					Credential: name,
				},
			}
			Expect(k8sClient.Create(ctx, clusterDeployment)).To(Succeed())

			clusterDeployment.Status = kcmv1beta1.ClusterDeploymentStatus{
				Conditions: []metav1.Condition{
					{
						Type:               kcmv1beta1.ReadyCondition,
						Status:             metav1.ConditionTrue,
						LastTransitionTime: metav1.Time{Time: time.Now()},
						Reason:             "ClusterReady",
						Message:            "Cluster is ready",
					},
					{
						Type:               kcmv1beta1.CAPIClusterSummaryCondition,
						Status:             metav1.ConditionTrue,
						LastTransitionTime: metav1.Time{Time: time.Now()},
						Reason:             "InfrastructureReady",
						Message:            "Infrastructure is ready",
					},
				},
			}
			Expect(k8sClient.Status().Update(ctx, clusterDeployment)).To(Succeed())
		}

		createSecret := func(secretName, namespace string) {
			kubeconfigSecret := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      secretName,
					Namespace: namespace,
					Labels:    map[string]string{},
				},
				Data: map[string][]byte{"value": []byte("")},
			}
			Expect(k8sClient.Create(ctx, kubeconfigSecret)).To(Succeed())
		}

		createCred := func(credName, secretName, namespace string) {
			cred := &kcmv1beta1.Credential{
				ObjectMeta: metav1.ObjectMeta{
					Name:      credName,
					Namespace: namespace,
				},
				Spec: kcmv1beta1.CredentialSpec{
					IdentityRef: &corev1.ObjectReference{
						Name:      secretName,
						Namespace: namespace,
					},
				},
			}
			Expect(k8sClient.Create(ctx, cred)).To(Succeed())
		}

		BeforeEach(func() {
			clusterDeploymentReconciler = &ClusterDeploymentReconciler{
				Client:                         k8sClient,
				Scheme:                         k8sClient.Scheme(),
				RemoteSecretManager:            remotesecret.NewFakeManager(k8sClient),
				IstioCertManager:               cert.New(k8sClient),
				RemoteSecretPropagationManager: multicluster.New(k8sClient),
			}

			By(fmt.Sprintf("creating the %s namespace", istio.IstioSystemNamespace))
			certNamespace := &corev1.Namespace{
				ObjectMeta: metav1.ObjectMeta{
					Name: istio.IstioSystemNamespace,
				},
			}
			err := k8sClient.Get(ctx, types.NamespacedName{
				Name:      istio.IstioSystemNamespace,
				Namespace: istio.IstioSystemNamespace,
			}, certNamespace)
			if err != nil && errors.IsNotFound(err) {
				Expect(k8sClient.Create(ctx, certNamespace)).To(Succeed())
			}

			_, rootCertificatePEM, rootKey := testCA(
				GinkgoT(),
				time.Now().Add(-time.Hour),
				time.Now().Add(365*24*time.Hour),
				nil,
				nil,
			)
			rootPrivateKeyDER, err := x509.MarshalPKCS8PrivateKey(rootKey)
			Expect(err).NotTo(HaveOccurred())
			rootPrivateKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rootPrivateKeyDER})
			for _, secret := range []*corev1.Secret{
				{
					ObjectMeta: metav1.ObjectMeta{Name: istio.IstioReleaseName + "-root", Namespace: istio.IstioSystemNamespace},
					Data: map[string][]byte{
						corev1.TLSCertKey:       rootCertificatePEM,
						corev1.TLSPrivateKeyKey: rootPrivateKeyPEM,
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{Name: multicluster.RootBundleSecretName, Namespace: istio.IstioSystemNamespace},
					Data:       map[string][]byte{"root-cert.pem": []byte("test root certificate")},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      cert.GetCASecretName(clusterDeploymentName, DefaultNamespace),
						Namespace: istio.IstioSystemNamespace,
					},
					Data: map[string][]byte{corev1.TLSCertKey: []byte("test intermediate certificate")},
				},
			} {
				existingSecret := &corev1.Secret{}
				err := k8sClient.Get(ctx, types.NamespacedName{Name: secret.Name, Namespace: secret.Namespace}, existingSecret)
				if errors.IsNotFound(err) {
					Expect(k8sClient.Create(ctx, secret)).To(Succeed())
				} else {
					Expect(err).NotTo(HaveOccurred())
				}
			}

			By("creating ClusterDeployment")
			createClusterDeployment(
				clusterDeploymentName,
				DefaultNamespace,
				clusterDeploymentLabels,
				clusterDeploymentAnnotations,
			)

			By("creating the fake Secret for the cluster deployment kubeconfig")
			createSecret(secretName, DefaultNamespace)
			createCred(
				clusterDeploymentName,
				secretName,
				DefaultNamespace,
			)

			createSecret(
				fmt.Sprintf("%s-%s", clusterDeploymentName, "kubeconfig"),
				k8s.DefaultKCMSystemNamespace,
			)
			createCred(
				clusterDeploymentName,
				fmt.Sprintf("%s-%s", clusterDeploymentName, "kubeconfig"),
				k8s.DefaultKCMSystemNamespace,
			)
		})

		// Test cases

		It("should successfully reconcile the resource", func() {
			By("Reconciling the created resource")
			clusterDeployment := &kcmv1beta1.ClusterDeployment{}
			err := k8sClient.Get(ctx, clusterDeploymentNamespacedName, clusterDeployment)
			Expect(err).NotTo(HaveOccurred())

			_, err = clusterDeploymentReconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: clusterDeploymentNamespacedName,
			})
			Expect(err).NotTo(HaveOccurred())

			remoteSecret := &corev1.Secret{}
			err = k8sClient.Get(ctx, remoteSecretNamespacedName, remoteSecret)
			Expect(err).NotTo(HaveOccurred())

			cert := &cmv1.Certificate{}
			err = k8sClient.Get(ctx, clusterCertificateNamespacedName, cert)
			Expect(err).NotTo(HaveOccurred())
			Expect(cert.Spec.CommonName).To(Equal(fmt.Sprintf("%s CA", clusterDeploymentName)))
		})

		It("should successfully reconcile the resource when deleted", func() {
			By("Reconciling the deleted resource")
			clusterDeployment := &kcmv1beta1.ClusterDeployment{}
			err := k8sClient.Get(ctx, clusterDeploymentNamespacedName, clusterDeployment)
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Delete(ctx, clusterDeployment)).To(Succeed())

			secret := &corev1.Secret{}
			err = k8sClient.Get(ctx, clusterDeploymentNamespacedName, secret)
			Expect(errors.IsNotFound(err)).To(BeTrue())
		})

		It("should successfully reconcile the resource when not ready", func() {
			By("Reconciling the not ready resource")
			clusterDeployment := &kcmv1beta1.ClusterDeployment{}
			err := k8sClient.Get(ctx, clusterDeploymentNamespacedName, clusterDeployment)
			Expect(err).NotTo(HaveOccurred())

			for i := range clusterDeployment.Status.Conditions {
				if clusterDeployment.Status.Conditions[i].Type == kcmv1beta1.ReadyCondition {
					clusterDeployment.Status.Conditions[i].Status = metav1.ConditionFalse
					break
				}
			}

			err = k8sClient.Status().Update(ctx, clusterDeployment)
			Expect(err).NotTo(HaveOccurred())

			_, err = clusterDeploymentReconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: clusterDeploymentNamespacedName,
			})
			Expect(err).NotTo(HaveOccurred())

			secret := &corev1.Secret{}
			err = k8sClient.Get(ctx, clusterDeploymentNamespacedName, secret)
			Expect(errors.IsNotFound(err)).To(BeTrue())
		})

		It("should successfully reconcile when remote secret already exists", func() {
			By("Reconciling the resource with existed remote secret")
			clusterDeployment := &kcmv1beta1.ClusterDeployment{}
			err := k8sClient.Get(ctx, clusterDeploymentNamespacedName, clusterDeployment)
			Expect(err).NotTo(HaveOccurred())

			_, err = clusterDeploymentReconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: clusterDeploymentNamespacedName,
			})
			Expect(err).NotTo(HaveOccurred())

			_, err = clusterDeploymentReconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: clusterDeploymentNamespacedName,
			})
			Expect(err).NotTo(HaveOccurred())

			secret := &corev1.Secret{}
			err = k8sClient.Get(ctx, remoteSecretNamespacedName, secret)
			Expect(err).NotTo(HaveOccurred())
		})

		It("should successfully reconcile after creating and deleting resource", func() {
			By("Verifying resource reconciliation after creation and deletion")
			cd := &kcmv1beta1.ClusterDeployment{}
			err := k8sClient.Get(ctx, clusterDeploymentNamespacedName, cd)
			Expect(err).NotTo(HaveOccurred())

			_, err = clusterDeploymentReconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: clusterDeploymentNamespacedName,
			})
			Expect(err).NotTo(HaveOccurred())

			Expect(k8sClient.Delete(ctx, cd)).To(Succeed())

			_, err = clusterDeploymentReconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: clusterDeploymentNamespacedName,
			})
			Expect(err).NotTo(HaveOccurred())

			secret := &corev1.Secret{}
			err = k8sClient.Get(ctx, remoteSecretNamespacedName, secret)
			Expect(errors.IsNotFound(err)).To(BeTrue())

			cert := &cmv1.Certificate{}
			err = k8sClient.Get(ctx, clusterCertificateNamespacedName, cert)
			Expect(errors.IsNotFound(err)).To(BeTrue())
		})

		It("should clean up the resources when the istio-role label is removed", func() {
			By("Running the controller in a manager, so its event filter is applied")
			mgr, err := ctrl.NewManager(cfg, ctrl.Options{
				Scheme:  k8sClient.Scheme(),
				Metrics: metricsserver.Options{BindAddress: "0"},
			})
			Expect(err).NotTo(HaveOccurred())
			Expect(clusterDeploymentReconciler.SetupWithManager(mgr)).To(Succeed())

			mgrCtx, stopManager := context.WithCancel(ctx)
			mgrStopped := make(chan error, 1)
			go func() { mgrStopped <- mgr.Start(mgrCtx) }()
			defer func() {
				stopManager()
				Eventually(mgrStopped, "30s").Should(Receive(Succeed()))
			}()

			// existing returns the names of the per-cluster resources that are still present.
			existing := func(g Gomega) []string {
				names := []string{}
				for name, get := range map[string]func() error{
					"remote secret": func() error {
						return k8sClient.Get(ctx, remoteSecretNamespacedName, &corev1.Secret{})
					},
					"certificate": func() error {
						return k8sClient.Get(ctx, clusterCertificateNamespacedName, &cmv1.Certificate{})
					},
					"MultiClusterService": func() error {
						return k8sClient.Get(ctx, types.NamespacedName{
							Name: multicluster.MultiClusterServiceName(clusterDeploymentName, DefaultNamespace),
						}, &kcmv1beta1.MultiClusterService{})
					},
				} {
					err := get()
					g.Expect(client.IgnoreNotFound(err)).NotTo(HaveOccurred())
					if err == nil {
						names = append(names, name)
					}
				}
				return names
			}
			Eventually(existing, "15s", "200ms").Should(
				ConsistOf("remote secret", "certificate", "MultiClusterService"))

			By("Removing the istio-role label")
			cd := &kcmv1beta1.ClusterDeployment{}
			Expect(k8sClient.Get(ctx, clusterDeploymentNamespacedName, cd)).To(Succeed())
			patch := client.MergeFrom(cd.DeepCopy())
			delete(cd.Labels, labels.IstioRoleLabel)
			Expect(k8sClient.Patch(ctx, cd, patch)).To(Succeed())

			Eventually(existing, "10s", "200ms").Should(BeEmpty())
		})
	})
})

// A cluster that left the mesh must not keep its resources: its leftover intermediate
// would block the CA rotation, which only tracks clusters with the istio-role label.
func TestReconcileCleansUpWhenIstioRoleLabelIsRemoved(t *testing.T) {
	env := setupManualRotationEnv(t)
	ctx := t.Context()
	key := client.ObjectKeyFromObject(env.childA.cd)

	remoteSecret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
		Name:      remotesecret.GetRemoteSecretName(key.Name, key.Namespace),
		Namespace: istio.IstioSystemNamespace,
	}}
	if err := env.mgmtClient.Create(ctx, remoteSecret); err != nil {
		t.Fatal(err)
	}

	cd := &kcmv1beta1.ClusterDeployment{}
	if err := env.mgmtClient.Get(ctx, key, cd); err != nil {
		t.Fatal(err)
	}
	delete(cd.Labels, labels.IstioRoleLabel)
	if err := env.mgmtClient.Update(ctx, cd); err != nil {
		t.Fatal(err)
	}

	reconciler := &ClusterDeploymentReconciler{
		Client:                         env.mgmtClient,
		RemoteSecretManager:            remotesecret.NewFakeManager(env.mgmtClient),
		IstioCertManager:               cert.New(env.mgmtClient),
		RemoteSecretPropagationManager: multicluster.New(env.mgmtClient),
	}
	if _, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key}); err != nil {
		t.Fatal(err)
	}

	for _, obj := range []client.Object{
		remoteSecret,
		&cmv1.Certificate{ObjectMeta: metav1.ObjectMeta{
			Name:      cert.GetCertName(key.Name, key.Namespace),
			Namespace: istio.IstioSystemNamespace,
		}},
		&kcmv1beta1.MultiClusterService{ObjectMeta: metav1.ObjectMeta{
			Name: multicluster.MultiClusterServiceName(key.Name, key.Namespace),
		}},
	} {
		if err := env.mgmtClient.Get(ctx, client.ObjectKeyFromObject(obj), obj); !errors.IsNotFound(err) {
			t.Errorf("expected %T %s to be deleted, got err=%v", obj, obj.GetName(), err)
		}
	}

	rotation := env.newManager()
	for range 3 {
		mustReconcile(t, rotation)
		simulateLocalControlPlaneReady(t, env.mgmtClient)
	}
	assertRotationPhase(t, env.mgmtClient, PhaseComplete)
}
