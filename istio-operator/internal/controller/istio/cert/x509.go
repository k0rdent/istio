package cert

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"sort"
	"time"

	"github.com/k0rdent/istio/istio-operator/internal/controller/istio"
	"github.com/k0rdent/istio/istio-operator/internal/controller/utils"
	"github.com/k0rdent/istio/istio-operator/internal/hash"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	// certificatePEMBlockType is the PEM label used for DER-encoded X.509 certificates.
	certificatePEMBlockType = "CERTIFICATE"
	// defaultHelmReleaseName is accepted when recognizing chart-managed resources.
	defaultHelmReleaseName = "k0rdent-istio"
)

// ParseFirstCertificate decodes and parses the first X.509 certificate in PEM data.
func ParseFirstCertificate(data []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != certificatePEMBlockType {
		return nil, fmt.Errorf("PEM data does not contain a certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

// ParseCertificates parses all valid X.509 certificates from PEM data, ignoring non-certificate blocks.
func ParseCertificates(data []byte) []*x509.Certificate {
	var certificates []*x509.Certificate
	for len(data) > 0 {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}

		data = rest
		if block.Type != certificatePEMBlockType {
			continue
		}

		certificate, err := x509.ParseCertificate(block.Bytes)
		if err == nil {
			certificates = append(certificates, certificate)
		}
	}
	return certificates
}

// ParseCertificatesStrict parses PEM data requiring one or more valid CERTIFICATE blocks and no trailing garbage.
func ParseCertificatesStrict(data []byte) ([]*x509.Certificate, error) {
	var certificates []*x509.Certificate
	for len(bytes.TrimSpace(data)) > 0 {
		block, rest := pem.Decode(data)
		if block == nil {
			return nil, fmt.Errorf("invalid PEM data")
		}
		data = rest
		if block.Type != certificatePEMBlockType {
			return nil, fmt.Errorf("unexpected PEM block type %q", block.Type)
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("invalid certificate PEM block: %w", err)
		}
		certificates = append(certificates, certificate)
	}
	if len(certificates) == 0 {
		return nil, fmt.Errorf("no certificates found")
	}
	return certificates, nil
}

// ParseRootKeyPair validates a root CA Secret's tls.crt/tls.key pair and returns the parsed self-signed root CA.
func ParseRootKeyPair(secret *corev1.Secret) (*x509.Certificate, error) {
	if secret == nil {
		return nil, fmt.Errorf("root Secret is nil")
	}

	certPEM := secret.Data[corev1.TLSCertKey]
	keyPEM := secret.Data[corev1.TLSPrivateKeyKey]
	if len(certPEM) == 0 || len(keyPEM) == 0 {
		return nil, fmt.Errorf("root Secret %q is missing %s or %s", secret.Name, corev1.TLSCertKey, corev1.TLSPrivateKeyKey)
	}

	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return nil, fmt.Errorf("root Secret %q has an invalid certificate/key pair: %w", secret.Name, err)
	}

	root, err := ParseFirstCertificate(certPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to parse root certificate from Secret %q: %w", secret.Name, err)
	}

	if !IsSelfSignedCA(root) {
		return nil, fmt.Errorf("certificate in Secret %q is not a self-signed CA", secret.Name)
	}
	return root, nil
}

// EncodeCertificatesDeterministic encodes unique certificates sorted by SHA-256 fingerprint
// so bundle bytes and hashes remain stable across reconciliations and root activation.
func EncodeCertificatesDeterministic(roots map[string]*x509.Certificate) ([]*x509.Certificate, []byte, error) {
	fingerprints := make([]string, 0, len(roots))
	for fp := range roots {
		fingerprints = append(fingerprints, fp)
	}
	sort.Strings(fingerprints)

	ordered := make([]*x509.Certificate, 0, len(fingerprints))
	var buf bytes.Buffer
	for _, fp := range fingerprints {
		root := roots[fp]
		if err := pem.Encode(&buf, &pem.Block{Type: certificatePEMBlockType, Bytes: root.Raw}); err != nil {
			return nil, nil, fmt.Errorf("failed to encode certificate: %w", err)
		}
		ordered = append(ordered, root)
	}
	return ordered, buf.Bytes(), nil
}

// EncodeSingleCertificatePEM encodes a single X.509 certificate into PEM format.
func EncodeSingleCertificatePEM(certificate *x509.Certificate) ([]byte, error) {
	var buf bytes.Buffer
	if err := pem.Encode(&buf, &pem.Block{Type: certificatePEMBlockType, Bytes: certificate.Raw}); err != nil {
		return nil, fmt.Errorf("failed to encode certificate: %w", err)
	}
	return buf.Bytes(), nil
}

// IsSelfSignedCA reports whether certificate is a self-signed CA certificate.
func IsSelfSignedCA(certificate *x509.Certificate) bool {
	return certificate != nil &&
		certificate.IsCA &&
		bytes.Equal(certificate.RawSubject, certificate.RawIssuer) &&
		certificate.CheckSignatureFrom(certificate) == nil
}

// IsValidAt reports whether certificate's validity window covers now.
func IsValidAt(certificate *x509.Certificate, now time.Time) bool {
	return certificate != nil && !now.Before(certificate.NotBefore) && now.Before(certificate.NotAfter)
}

// IsValidRootAt reports whether certificate is a self-signed CA valid at now.
func IsValidRootAt(certificate *x509.Certificate, now time.Time) bool {
	return IsSelfSignedCA(certificate) && IsValidAt(certificate, now)
}

// ChainsToRootAt reports whether intermediate is a currently valid CA signed by root
// whose lifetime does not extend beyond root's expiry.
func ChainsToRootAt(intermediate, root *x509.Certificate, now time.Time) bool {
	if intermediate == nil || !intermediate.IsCA || !IsValidAt(intermediate, now) || !IsValidRootAt(root, now) {
		return false
	}
	if intermediate.NotAfter.After(root.NotAfter) {
		return false
	}
	if !bytes.Equal(intermediate.RawIssuer, root.RawSubject) {
		return false
	}
	if len(intermediate.AuthorityKeyId) > 0 && len(root.SubjectKeyId) > 0 &&
		!bytes.Equal(intermediate.AuthorityKeyId, root.SubjectKeyId) {
		return false
	}
	return intermediate.CheckSignatureFrom(root) == nil
}

// LeafChainValidForRootAt verifies that chain[0] is currently valid and chains to root
// through a valid intermediate whose lifetime covers chain[0] and does not exceed root.
func LeafChainValidForRootAt(
	chain []*x509.Certificate,
	fallbackIntermediates []*x509.Certificate,
	root *x509.Certificate,
	now time.Time,
) bool {
	if len(chain) == 0 || !IsValidAt(chain[0], now) || !IsValidRootAt(root, now) {
		return false
	}
	leaf := chain[0]
	if leaf.NotAfter.After(root.NotAfter) {
		return false
	}

	rootPool := x509.NewCertPool()
	rootPool.AddCert(root)

	intermediatePool := x509.NewCertPool()
	addCandidate := func(candidate *x509.Certificate) {
		if ChainsToRootAt(candidate, root, now) && !leaf.NotAfter.After(candidate.NotAfter) {
			intermediatePool.AddCert(candidate)
		}
	}
	for _, candidate := range chain[1:] {
		addCandidate(candidate)
	}
	for _, candidate := range fallbackIntermediates {
		addCandidate(candidate)
	}

	_, err := leaf.Verify(x509.VerifyOptions{
		Roots:         rootPool,
		Intermediates: intermediatePool,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	return err == nil
}

// LeafSignedBySignersAt verifies that chain[0] is valid at now and is signed by one of
// the provided active intermediate signers chaining to at least one valid root in roots.
// Unlike LeafChainValidForRootAt, retired intermediates embedded in chain[1:] are ignored
// so leaf certificates are reissued when an intermediate CA rotates under the same root.
func LeafSignedBySignersAt(
	chain []*x509.Certificate,
	signers []*x509.Certificate,
	roots []*x509.Certificate,
	now time.Time,
) bool {
	if len(chain) == 0 || len(signers) == 0 || len(roots) == 0 || !IsValidAt(chain[0], now) {
		return false
	}
	leaf := chain[0]

	rootPool := x509.NewCertPool()
	var validRoots []*x509.Certificate
	for _, root := range roots {
		if IsValidRootAt(root, now) && !leaf.NotAfter.After(root.NotAfter) {
			rootPool.AddCert(root)
			validRoots = append(validRoots, root)
		}
	}
	if len(validRoots) == 0 {
		return false
	}

	intermediatePool := x509.NewCertPool()
	addedSigner := false
	for _, signer := range signers {
		if signer == nil || leaf.NotAfter.After(signer.NotAfter) {
			continue
		}
		for _, root := range validRoots {
			if ChainsToRootAt(signer, root, now) {
				intermediatePool.AddCert(signer)
				addedSigner = true
				break
			}
		}
	}
	if !addedSigner {
		return false
	}

	_, err := leaf.Verify(x509.VerifyOptions{
		Roots:         rootPool,
		Intermediates: intermediatePool,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	return err == nil
}

// Fingerprint returns the SHA-256 hex digest of a certificate's DER bytes.
func Fingerprint(certificate *x509.Certificate) string {
	return hash.SHA256Hex(certificate.Raw)
}

// ContainsAllRoots reports whether bundle contains every certificate in required.
func ContainsAllRoots(bundle, required []*x509.Certificate) bool {
	if len(required) == 0 {
		return false
	}
	available := fingerprintSet(bundle)
	for _, root := range required {
		if _, ok := available[Fingerprint(root)]; !ok {
			return false
		}
	}
	return true
}

// SameRootSet reports whether actual and expected contain the exact same set of self-signed root CAs.
func SameRootSet(actual, expected []*x509.Certificate) bool {
	if len(expected) == 0 {
		return false
	}
	actualSet := make(map[string]struct{}, len(actual))
	for _, candidate := range actual {
		if IsSelfSignedCA(candidate) {
			actualSet[Fingerprint(candidate)] = struct{}{}
		}
	}
	expectedSet := fingerprintSet(expected)
	if len(actualSet) != len(expectedSet) {
		return false
	}
	for fp := range expectedSet {
		if _, ok := actualSet[fp]; !ok {
			return false
		}
	}
	return true
}

// fingerprintSet indexes certificates by their SHA-256 fingerprints for
// order-independent membership comparisons.
func fingerprintSet(certificates []*x509.Certificate) map[string]struct{} {
	set := make(map[string]struct{}, len(certificates))
	for _, certificate := range certificates {
		if certificate != nil {
			set[Fingerprint(certificate)] = struct{}{}
		}
	}
	return set
}

// EarliestExpiry returns the earliest NotAfter timestamp across certificates.
func EarliestExpiry(certificates []*x509.Certificate) time.Time {
	var earliest time.Time
	for _, certificate := range certificates {
		if certificate == nil {
			continue
		}
		if earliest.IsZero() || certificate.NotAfter.Before(earliest) {
			earliest = certificate.NotAfter
		}
	}
	return earliest
}

// IsManagedByChartOrOperator reports whether obj is managed by the istio-operator or the k0rdent-istio Helm release.
func IsManagedByChartOrOperator(obj metav1.Object) bool {
	if utils.IsResourceCreatedByOperator(obj) {
		return true
	}
	annotations := obj.GetAnnotations()
	releaseName := annotations[istio.HelmReleaseNameAnnotation]
	return (releaseName == istio.IstioReleaseName || releaseName == defaultHelmReleaseName) &&
		annotations[istio.HelmReleaseNamespaceAnnotation] == obj.GetNamespace()
}
