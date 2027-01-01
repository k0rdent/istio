package k8s

import (
	"context"
	"fmt"

	kcmv1beta1 "github.com/K0rdent/kcm/api/v1beta1"
	cmv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	sveltosv1beta1 "github.com/projectsveltos/addon-controller/api/v1beta1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/kubernetes"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

var LocalKubeClient *KubeClient
var scheme = runtime.NewScheme()

func init() {
	utilruntime.Must(kcmv1beta1.AddToScheme(scheme))
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(cmv1.AddToScheme(scheme))
	utilruntime.Must(sveltosv1beta1.AddToScheme(scheme))
}

type KubeClient struct {
	Client    client.Client
	Config    clientcmd.ClientConfig
	Clientset *kubernetes.Clientset
}

func NewClient() (*KubeClient, error) {
	config := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
		clientcmd.NewDefaultClientConfigLoadingRules(),
		&clientcmd.ConfigOverrides{},
	)

	return newKubeClient(config)
}

func NewKubeClientFromKubeconfig(kubeconfig []byte) (*KubeClient, error) {
	config, err := clientcmd.NewClientConfigFromBytes(kubeconfig)
	if err != nil {
		return nil, err
	}

	return newKubeClient(config)
}

func GetKubeconfigFromClusterDeployment(ctx context.Context, client client.Client, cd *kcmv1beta1.ClusterDeployment) ([]byte, error) {
	kubeconfigSecretName, err := GetKubeconfigSecretName(ctx, client, cd)
	if err != nil {
		return nil, fmt.Errorf("failed to get kubeconfig secret name: %w", err)
	}

	return GetKubeconfigFromSecretInNamespace(ctx, client, kubeconfigSecretName, cd.Namespace, DefaultKubeconfigSecretKey)
}

// GetClusterKubeconfig resolves the kubeconfig for a ClusterDeployment, accounting for
// regional KCM clusters where the kubeconfig Secret lives in the regional cluster.
func GetClusterKubeconfig(ctx context.Context, mgmtClient client.Client, cd *kcmv1beta1.ClusterDeployment) ([]byte, error) {
	secretClient := mgmtClient
	if CreatedInKCMRegion(cd) {
		regionClusterName, err := GetKcmRegionClusterNameRelatedToClusterDeployment(ctx, mgmtClient, cd)
		if err != nil {
			return nil, fmt.Errorf("failed to get cluster region: %w", err)
		}
		regionKubeconfig, err := GetKubeconfigByRegionName(ctx, mgmtClient, regionClusterName)
		if err != nil {
			return nil, fmt.Errorf("failed to get kubeconfig by region name: %w", err)
		}
		if regionKubeconfig == nil {
			return nil, fmt.Errorf("no kubeconfig found for region cluster name: %s", regionClusterName)
		}
		regionClient, err := NewKubeClientFromKubeconfig(regionKubeconfig)
		if err != nil {
			return nil, fmt.Errorf("failed to create kube client from region kubeconfig: %w", err)
		}
		secretClient = regionClient.Client
	}

	kubeconfigSecretName, err := GetKubeconfigSecretName(ctx, mgmtClient, cd)
	if err != nil {
		return nil, fmt.Errorf("failed to get kubeconfig secret name: %w", err)
	}
	kubeconfig, err := GetKubeconfigFromSecretInNamespace(ctx, secretClient, kubeconfigSecretName, cd.Namespace, DefaultKubeconfigSecretKey)
	if err != nil {
		return nil, fmt.Errorf("failed to get kubeconfig from secret: %w", err)
	}
	return kubeconfig, nil
}

// NewClusterClient builds a KubeClient targeting the member cluster represented by cd.
func NewClusterClient(ctx context.Context, mgmtClient client.Client, cd *kcmv1beta1.ClusterDeployment) (*KubeClient, error) {
	kubeconfig, err := GetClusterKubeconfig(ctx, mgmtClient, cd)
	if err != nil {
		return nil, err
	}
	return NewKubeClientFromKubeconfig(kubeconfig)
}

func GetKubeconfigFromSecret(ctx context.Context, client client.Client, secretName, secretKey string) ([]byte, error) {
	return GetKubeconfigFromSecretInNamespace(ctx, client, secretName, DefaultKCMSystemNamespace, secretKey)
}

func GetKubeconfigFromSecretInNamespace(ctx context.Context, client client.Client, secretName, namespace, secretKey string) ([]byte, error) {
	secret, err := GetSecret(ctx, client, secretName, namespace)
	if err != nil {
		return nil, fmt.Errorf("failed to get secret: %w", err)
	}

	kubeconfig := GetSecretValue(secret, secretKey)
	if kubeconfig == nil {
		return nil, fmt.Errorf("kubeconfig is empty")
	}

	return kubeconfig, nil
}

func NewKubeClientFromSecret(ctx context.Context, client client.Client, secretName, namespace string) (*KubeClient, error) {
	secret, err := GetSecret(ctx, client, secretName, namespace)
	if err != nil {
		return nil, fmt.Errorf("failed to get secret: %w", err)
	}

	kubeconfig := GetSecretValue(secret, DefaultKubeconfigSecretKey)
	if kubeconfig == nil {
		return nil, fmt.Errorf("kubeconfig is empty")
	}

	kubeClient, err := NewKubeClientFromKubeconfig(kubeconfig)
	if err != nil {
		return nil, fmt.Errorf("failed to create new client from kubeconfig: %w", err)
	}

	return kubeClient, nil
}

func newKubeClient(config clientcmd.ClientConfig) (*KubeClient, error) {
	restConfig, err := config.ClientConfig()
	if err != nil {
		return nil, err
	}

	clientset, err := kubernetes.NewForConfig(restConfig)
	if err != nil {
		return nil, err
	}

	client, err := client.New(restConfig, client.Options{
		Scheme: scheme,
	})
	if err != nil {
		return nil, err
	}

	return &KubeClient{
		Client:    client,
		Clientset: clientset,
		Config:    config,
	}, nil
}
