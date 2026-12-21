package istio

import (
	"fmt"

	"github.com/k0rdent/istio/istio-operator/internal/labels"
)

// `child` is deprecated but still supported
var IstioRoleLabelExpectedValues = []string{
	labels.IstioRoleLabelMemberValue,
	labels.IstioRoleLabelChildValue,
}

// By default "istio-system"
var IstioSystemNamespace string

// By default "k0rdent-istio"
var IstioReleaseName string

// By default is empty string, but can be set by the `release-version` flag or the `RELEASE_VERSION` environment variable.
var ReleaseVersion string

const (
	// RootBundleSecretName is the durable Secret storing the public Istio root CA bundle.
	RootBundleSecretName = "k0rdent-istio-root-bundle"
	// RootCertConfigMapName is the ConfigMap published by cert-manager-istio-csr in namespaces.
	RootCertConfigMapName = "istio-ca-root-cert"
	// RootCertPEMKey is the PEM bundle key expected by Istiod and cert-manager-istio-csr.
	RootCertPEMKey = "root-cert.pem"
	// CACertKey is the standard CA certificate key in Kubernetes TLS/CA Secrets.
	CACertKey = "ca.crt"
	// IstiodCertificateName is the cert-manager Certificate serving Istiod TLS.
	IstiodCertificateName = "istiod"

	// HelmReleaseNameAnnotation identifies the Helm release managing a resource.
	HelmReleaseNameAnnotation = "meta.helm.sh/release-name"
	// HelmReleaseNamespaceAnnotation identifies the namespace of the owning Helm release.
	HelmReleaseNamespaceAnnotation = "meta.helm.sh/release-namespace"
)

func ServiceTemplateName(template string) string {
	if ReleaseVersion == "" {
		return fmt.Sprintf("%s-%s", IstioReleaseName, template)
	}
	return fmt.Sprintf("%s-%s-%s", IstioReleaseName, template, ReleaseVersion)
}

// RootCACertificateName returns the cert-manager Certificate name for the managed Istio root CA.
func RootCACertificateName() string {
	return IstioReleaseName + "-root"
}

// RootCASecretName returns the active signing Secret name used by the Istio root Issuer.
func RootCASecretName() string {
	return IstioReleaseName + "-root"
}

// StagedRootCASecretName returns the Secret name where cert-manager stages a renewed root CA.
func StagedRootCASecretName() string {
	return IstioReleaseName + "-root-next"
}

// RootCAIssuerName returns the cert-manager Issuer name for the Istio root CA.
func RootCAIssuerName() string {
	return IstioReleaseName + "-root"
}
