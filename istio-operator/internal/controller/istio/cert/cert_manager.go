package cert

import (
	"context"
	"crypto/x509"
	stderrors "errors"
	"fmt"
	"maps"
	"reflect"
	"time"

	kcmv1beta1 "github.com/K0rdent/kcm/api/v1beta1"
	cmapiutil "github.com/cert-manager/cert-manager/pkg/api/util"
	cmv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmetav1 "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	"github.com/k0rdent/istio/istio-operator/internal/controller/istio"
	"github.com/k0rdent/istio/istio-operator/internal/controller/record"
	"github.com/k0rdent/istio/istio-operator/internal/controller/utils"
	"github.com/k0rdent/istio/istio-operator/internal/hash"
	"github.com/k0rdent/istio/istio-operator/internal/labels"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

// ErrWaitingForRootActivation marks transient failures where the active root
// cannot sign yet, but a valid staged root is waiting for the CA rotation
// manager to activate it. Callers should requeue instead of reporting an error.
var ErrWaitingForRootActivation = stderrors.New("waiting for root activation")

// reconcileOutcome distinguishes certificate creation and update events from
// a no-op reconciliation.
type reconcileOutcome int

const (
	certificateUnchanged reconcileOutcome = iota
	certificateCreated
	certificateUpdated
)

// CertManager creates, updates, and renews operator-managed Istio certificates.
type CertManager struct {
	k8sClient     client.Client
	settings      CertificateSettings
	rootCAManaged bool
}

// CertificateSettings defines the CA and leaf lifetimes used by managed
// certificates and the rollover safety checks.
type CertificateSettings struct {
	IntermediateDuration    time.Duration // Lifetime requested for managed intermediate CA certificates.
	IntermediateRenewBefore time.Duration // Renewal lead time for managed intermediate CAs.
	MaximumLeafDuration     time.Duration // Maximum leaf lifetime used by the root-retirement drain.
}

// DefaultCertificateSettings returns the standard 90-day intermediate and
// one-hour leaf policy.
func DefaultCertificateSettings() CertificateSettings {
	return CertificateSettings{
		IntermediateDuration:    90 * 24 * time.Hour,
		IntermediateRenewBefore: 30 * 24 * time.Hour,
		MaximumLeafDuration:     time.Hour,
	}
}

// Validate rejects lifetimes that cannot safely support intermediate and leaf renewal.
func (s CertificateSettings) Validate() error {
	if s.IntermediateDuration <= 0 {
		return fmt.Errorf("intermediate CA duration must be positive")
	}
	if s.IntermediateRenewBefore <= 0 || s.IntermediateRenewBefore >= s.IntermediateDuration {
		return fmt.Errorf("intermediate CA renew-before must be positive and less than its duration")
	}
	if s.MaximumLeafDuration <= 0 {
		return fmt.Errorf("maximum leaf certificate duration must be positive")
	}
	if s.MaximumLeafDuration >= s.IntermediateRenewBefore {
		return fmt.Errorf(
			"intermediate CA renew-before (%s) must exceed maximum leaf certificate duration (%s)",
			s.IntermediateRenewBefore,
			s.MaximumLeafDuration,
		)
	}
	return nil
}

// New constructs a CertManager with the default certificate lifetime policy.
func New(client client.Client) *CertManager {
	return NewWithSettings(client, DefaultCertificateSettings())
}

// NewWithSettings constructs a CertManager using the supplied lifetime policy.
func NewWithSettings(client client.Client, settings CertificateSettings) *CertManager {
	return &CertManager{
		k8sClient:     client,
		settings:      settings,
		rootCAManaged: true,
	}
}

// WithRootCAManaged configures whether the local managed-root signing checks apply.
func (cm *CertManager) WithRootCAManaged(managed bool) *CertManager {
	cm.rootCAManaged = managed
	return cm
}

// TryCreateForCluster reconciles the Istio intermediate CA certificate for the given cluster
// without requiring a ClusterDeployment object (used for management-cluster self-enrollment).
func (cm *CertManager) TryCreateForCluster(ctx context.Context, clusterName, clusterNamespace string) error {
	log := log.FromContext(ctx)
	desired := cm.generateClusterCACertificateByName(clusterName, clusterNamespace)

	outcome, err := cm.createOrUpdateCertificate(ctx, desired)
	if err != nil {
		return fmt.Errorf("failed to create or update istio certificate: %w", err)
	}
	if outcome != certificateUnchanged {
		log.Info("Reconciled intermediate Istio CA certificate for management cluster", "certificateName", desired.Name)
	}

	if err := cm.retireDeprecatedCertificateIfReady(ctx, clusterName, clusterNamespace); err != nil {
		log.Error(err, "Failed to retire deprecated Istio certificate")
	}
	return nil
}

func (cm *CertManager) TryCreate(ctx context.Context, clusterDeployment *kcmv1beta1.ClusterDeployment) error {
	log := log.FromContext(ctx)
	desired := cm.generateClusterCACertificate(clusterDeployment)

	outcome, err := cm.createOrUpdateCertificate(ctx, desired)
	if err != nil {
		return fmt.Errorf("failed to create istio certificate: %w", err)
	}
	switch outcome {
	case certificateCreated:
		cm.sendCreationEvent(clusterDeployment)
	case certificateUpdated:
		cm.sendUpdateEvent(clusterDeployment)
	}

	if err := cm.retireDeprecatedCertificateIfReady(ctx, clusterDeployment.Name, clusterDeployment.Namespace); err != nil {
		log.Error(err, "Failed to retire deprecated Istio certificate")
	}
	return nil
}

func (cm *CertManager) TryDelete(ctx context.Context, req ctrl.Request) error {
	certName := GetCertName(req.Name, req.Namespace)
	log := log.FromContext(ctx)

	if err := cm.tryDeleteDeprecatedCertificate(ctx, req.Name, req.Namespace); err != nil {
		return fmt.Errorf("failed to delete deprecated istio certificate: %w", err)
	}

	current := new(cmv1.Certificate)
	if err := cm.k8sClient.Get(ctx, types.NamespacedName{
		Name:      certName,
		Namespace: istio.IstioSystemNamespace,
	}, current); err != nil {
		if errors.IsNotFound(err) {
			log.Info("Istio Certificate already deleted", "certificateName", certName)
			return nil
		}
		return fmt.Errorf("failed to get istio certificate: %w", err)
	}

	if !utils.IsResourceCreatedByOperator(current) {
		log.Info("Certificate is not managed by the operator; leaving it unchanged",
			"certificateName", current.Name,
			"namespace", current.Namespace,
		)
		return nil
	}

	log.Info("Trying to delete istio certificate", "certificateName", certName)
	if err := cm.k8sClient.Delete(ctx, current); err != nil {
		if errors.IsNotFound(err) {
			log.Info("Istio Certificate already deleted", "certificateName", certName)
			return nil
		}
		return fmt.Errorf("failed to delete istio certificate: %w", err)
	}

	log.Info("Istio Certificate successfully deleted", "certificateName", certName)
	cm.sendDeletionEvent(req)
	return nil
}

// createOrUpdateCertificate creates missing certificates and converges policy
// only for operator-managed resources, preserving externally owned Certificates.
func (cm *CertManager) createOrUpdateCertificate(ctx context.Context, desired *cmv1.Certificate) (reconcileOutcome, error) {
	if err := cm.settings.Validate(); err != nil {
		return certificateUnchanged, err
	}

	current := new(cmv1.Certificate)
	err := cm.k8sClient.Get(ctx, types.NamespacedName{
		Name:      desired.Name,
		Namespace: desired.Namespace,
	}, current)
	if errors.IsNotFound(err) {
		if err := cm.validateRootCanSign(ctx, cm.settings.IntermediateDuration); err != nil {
			return certificateUnchanged, err
		}
		if err := cm.k8sClient.Create(ctx, desired); err != nil {
			return certificateUnchanged, err
		}
		return certificateCreated, nil
	}
	if err != nil {
		return certificateUnchanged, fmt.Errorf("failed to get certificate: %w", err)
	}

	if !utils.IsResourceCreatedByOperator(current) {
		log.FromContext(ctx).Info("Certificate already exists and is not managed by the operator; leaving it unchanged",
			"certificateName", current.Name,
			"namespace", current.Namespace,
		)
		return certificateUnchanged, nil
	}

	base := current.DeepCopy()
	if !applyManagedCertificatePolicy(current, desired) {
		return certificateUnchanged, nil
	}
	if err := cm.validateRootCanSign(ctx, cm.settings.IntermediateDuration); err != nil {
		return certificateUnchanged, err
	}
	if err := cm.k8sClient.Patch(ctx, current, client.MergeFrom(base)); err != nil {
		return certificateUnchanged, fmt.Errorf("failed to update managed certificate: %w", err)
	}
	return certificateUpdated, nil
}

// applyManagedCertificatePolicy converges managed lifetime, rotation, identity, and label fields
// on current while preserving unrelated user or cert-manager settings on existing Certificates.
func applyManagedCertificatePolicy(current, desired *cmv1.Certificate) bool {
	before := current.DeepCopy()

	current.Spec.IsCA = desired.Spec.IsCA
	current.Spec.CommonName = desired.Spec.CommonName
	current.Spec.Duration = desired.Spec.Duration
	current.Spec.RenewBefore = desired.Spec.RenewBefore
	current.Spec.RenewBeforePercentage = nil
	current.Spec.Subject = desired.Spec.Subject
	current.Spec.SecretName = desired.Spec.SecretName
	current.Spec.IssuerRef = desired.Spec.IssuerRef
	if current.Spec.PrivateKey == nil {
		current.Spec.PrivateKey = desired.Spec.PrivateKey.DeepCopy()
	} else {
		current.Spec.PrivateKey.RotationPolicy = desired.Spec.PrivateKey.RotationPolicy
	}

	if current.Labels == nil {
		current.Labels = make(map[string]string, len(desired.Labels))
	}
	maps.Copy(current.Labels, desired.Labels)

	return !reflect.DeepEqual(before.Spec, current.Spec) || !reflect.DeepEqual(before.Labels, current.Labels)
}

// RenewManagedCertificate asks cert-manager to issue a fresh key and certificate.
// External certificates are deliberately left untouched because their owners may
// have a separate issuance and key-management process.
func (cm *CertManager) RenewManagedCertificate(ctx context.Context, name string) error {
	certificate := new(cmv1.Certificate)
	if err := cm.k8sClient.Get(ctx, types.NamespacedName{
		Name:      name,
		Namespace: istio.IstioSystemNamespace,
	}, certificate); err != nil {
		return fmt.Errorf("failed to get certificate %q: %w", name, err)
	}
	if !IsManagedByChartOrOperator(certificate) {
		return fmt.Errorf("certificate %q is not managed by the Istio chart or operator", name)
	}
	if cmapiutil.CertificateHasCondition(certificate, cmv1.CertificateCondition{
		Type:   cmv1.CertificateConditionIssuing,
		Status: cmmetav1.ConditionTrue,
	}) {
		return nil
	}

	if err := cm.validateRenewalLifetime(ctx, certificate); err != nil {
		return err
	}

	return SetCertificateIssuing(ctx, cm.k8sClient, certificate, "Reissuing certificate for Istio CA rotation")
}

// SetCertificateIssuing marks a managed cert-manager Certificate as Issuing=True if not already issuing.
func SetCertificateIssuing(ctx context.Context, k8sClient client.Client, certificate *cmv1.Certificate, message string) error {
	if !IsManagedByChartOrOperator(certificate) {
		return fmt.Errorf("certificate %q is not managed by the Istio chart or operator", certificate.Name)
	}
	if cmapiutil.CertificateHasCondition(certificate, cmv1.CertificateCondition{
		Type:   cmv1.CertificateConditionIssuing,
		Status: cmmetav1.ConditionTrue,
	}) {
		return nil
	}
	cmapiutil.SetCertificateCondition(
		certificate,
		certificate.Generation,
		cmv1.CertificateConditionIssuing,
		cmmetav1.ConditionTrue,
		"ManuallyTriggered",
		message,
	)
	if err := k8sClient.Status().Update(ctx, certificate); err != nil {
		return fmt.Errorf("failed to request certificate renewal for %q: %w", certificate.Name, err)
	}
	return nil
}

// ValidateSignerCanIssue verifies that at least one active signer (and root) outlives requestedDuration at now.
func ValidateSignerCanIssue(
	signers []*x509.Certificate,
	roots []*x509.Certificate,
	requestedDuration time.Duration,
	now time.Time,
) error {
	if requestedDuration <= 0 {
		return fmt.Errorf("requested certificate duration must be positive")
	}
	for _, signer := range signers {
		if !IsValidAt(signer, now) || now.Add(requestedDuration).After(signer.NotAfter) {
			continue
		}
		for _, root := range roots {
			if ChainsToRootAt(signer, root, now) && !now.Add(requestedDuration).After(root.NotAfter) {
				return nil
			}
		}
	}
	earliestSigner := EarliestExpiry(signers)
	if !earliestSigner.IsZero() && now.Add(requestedDuration).After(earliestSigner) {
		return fmt.Errorf(
			"signing intermediate CA expires at %s before it can safely sign a %s certificate; renew the intermediate CA first",
			earliestSigner.UTC().Format(time.RFC3339),
			requestedDuration,
		)
	}
	earliestRoot := EarliestExpiry(roots)
	if !earliestRoot.IsZero() && now.Add(requestedDuration).After(earliestRoot) {
		return fmt.Errorf(
			"trusted root CA expires at %s before it can safely sign a %s certificate; renew the root CA first",
			earliestRoot.UTC().Format(time.RFC3339),
			requestedDuration,
		)
	}
	return fmt.Errorf("no valid signing CA chain is available for a %s certificate", requestedDuration)
}

// validateRenewalLifetime checks that the requested certificate duration can
// fit within the relevant signing root's remaining validity.
func (cm *CertManager) validateRenewalLifetime(ctx context.Context, certificate *cmv1.Certificate) error {
	// A self-signed root CA renews to replace an aging root rather than chaining to it.
	if certificate.Name == istio.RootCACertificateName() || certificate.Spec.SecretName == istio.StagedRootCASecretName() {
		if certificate.Spec.Duration != nil && certificate.Spec.Duration.Duration <= 0 {
			return fmt.Errorf("root CA duration must be positive")
		}
		return nil
	}

	defaultDuration := cm.settings.IntermediateDuration
	if !certificate.Spec.IsCA {
		defaultDuration = cm.settings.MaximumLeafDuration
	}
	requestedDuration := defaultDuration
	if certificate.Spec.Duration != nil && certificate.Spec.Duration.Duration > 0 {
		requestedDuration = certificate.Spec.Duration.Duration
	}
	return cm.validateRootCanSign(ctx, requestedDuration)
}

// validateRootCanSign checks the managed root; external issuers own their signing policy.
func (cm *CertManager) validateRootCanSign(ctx context.Context, requestedDuration time.Duration) error {
	if !cm.rootCAManaged {
		return nil
	}
	rootSecret := new(corev1.Secret)
	if err := cm.k8sClient.Get(ctx, types.NamespacedName{
		Name:      istio.RootCASecretName(),
		Namespace: istio.IstioSystemNamespace,
	}, rootSecret); err != nil {
		return fmt.Errorf("failed to read current Istio root CA before issuing certificate: %w", err)
	}
	root, err := ParseRootKeyPair(rootSecret)
	if err != nil {
		return fmt.Errorf("current Istio root CA is invalid: %w", err)
	}
	now := time.Now()
	var rootErr error
	if !IsValidRootAt(root, now) {
		rootErr = fmt.Errorf("current Istio root CA is not currently valid")
	} else if now.Add(requestedDuration).After(root.NotAfter) {
		rootErr = fmt.Errorf(
			"current Istio root CA expires at %s before it can safely sign a %s certificate; renew the root CA first",
			root.NotAfter.UTC().Format(time.RFC3339),
			requestedDuration,
		)
	}
	if rootErr == nil {
		return nil
	}
	if cm.stagedRootCanSign(ctx, requestedDuration, now) {
		return fmt.Errorf("%w: %w", ErrWaitingForRootActivation, rootErr)
	}
	return rootErr
}

// stagedRootCanSign reports whether the staged replacement root exists and is
// valid long enough to sign a certificate for requestedDuration once activated.
func (cm *CertManager) stagedRootCanSign(ctx context.Context, requestedDuration time.Duration, now time.Time) bool {
	stagedSecret := new(corev1.Secret)
	if err := cm.k8sClient.Get(ctx, types.NamespacedName{
		Name:      istio.StagedRootCASecretName(),
		Namespace: istio.IstioSystemNamespace,
	}, stagedSecret); err != nil {
		return false
	}
	staged, err := ParseRootKeyPair(stagedSecret)
	if err != nil {
		return false
	}
	return IsValidRootAt(staged, now) && !now.Add(requestedDuration).After(staged.NotAfter)
}

func (cm *CertManager) generateClusterCACertificate(cd *kcmv1beta1.ClusterDeployment) *cmv1.Certificate {
	return cm.generateClusterCACertificateByName(cd.Name, cd.Namespace)
}

func (cm *CertManager) generateClusterCACertificateByName(clusterName, clusterNamespace string) *cmv1.Certificate {
	certName := GetCertName(clusterName, clusterNamespace)
	caSecretName := GetCASecretName(clusterName, clusterNamespace)

	return &cmv1.Certificate{
		ObjectMeta: metav1.ObjectMeta{
			Name:      certName,
			Namespace: istio.IstioSystemNamespace,
			Labels: map[string]string{
				labels.ManagedByLabel:           labels.ManagedByIstioOperator,
				labels.K0rdentIstioVersionLabel: istio.ReleaseVersion,
				labels.ClusterNameLabel:         clusterName,
				labels.ClusterNamespaceLabel:    clusterNamespace,
			},
		},
		Spec: cmv1.CertificateSpec{
			IsCA:       true,
			CommonName: fmt.Sprintf("%s CA", clusterName),
			Duration: &metav1.Duration{
				Duration: cm.settings.IntermediateDuration,
			},
			RenewBefore: &metav1.Duration{
				Duration: cm.settings.IntermediateRenewBefore,
			},
			Subject: &cmv1.X509Subject{
				Organizations: []string{"Istio"},
			},
			PrivateKey: &cmv1.CertificatePrivateKey{
				Algorithm:      cmv1.ECDSAKeyAlgorithm,
				Size:           521,
				RotationPolicy: cmv1.RotationPolicyAlways,
			},
			SecretName: caSecretName,
			IssuerRef: cmmetav1.ObjectReference{
				Name:  istio.RootCAIssuerName(),
				Kind:  "Issuer",
				Group: "cert-manager.io",
			},
		},
	}
}

// retireDeprecatedCertificateIfReady deletes a legacy-named Certificate only after the replacement
// CA Secret and root trust bundle are present, preserving working legacy certificates during upgrade.
func (cm *CertManager) retireDeprecatedCertificateIfReady(ctx context.Context, name, namespace string) error {
	bundle := new(corev1.Secret)
	if err := cm.k8sClient.Get(ctx, types.NamespacedName{
		Name:      istio.RootBundleSecretName,
		Namespace: istio.IstioSystemNamespace,
	}, bundle); err != nil {
		return client.IgnoreNotFound(err)
	}
	if len(bundle.Data[istio.RootCertPEMKey]) == 0 {
		return nil
	}

	replacementSecret := new(corev1.Secret)
	if err := cm.k8sClient.Get(ctx, types.NamespacedName{
		Name:      GetCASecretName(name, namespace),
		Namespace: istio.IstioSystemNamespace,
	}, replacementSecret); err != nil {
		return client.IgnoreNotFound(err)
	}
	if _, err := ParseFirstCertificate(replacementSecret.Data[corev1.TLSCertKey]); err != nil {
		return nil
	}

	return cm.tryDeleteDeprecatedCertificate(ctx, name, namespace)
}

func (cm *CertManager) tryDeleteDeprecatedCertificate(ctx context.Context, name, namespace string) error {
	cert := new(cmv1.Certificate)
	if err := cm.k8sClient.Get(ctx, types.NamespacedName{
		Name:      getDeprecatedCertName(name, namespace),
		Namespace: istio.IstioSystemNamespace,
	}, cert); err != nil {
		return client.IgnoreNotFound(err)
	}

	if !utils.IsResourceCreatedByOperator(cert) {
		return nil
	}

	return client.IgnoreNotFound(cm.k8sClient.Delete(ctx, cert))
}

func (cm *CertManager) sendCreationEvent(cd *kcmv1beta1.ClusterDeployment) {
	record.Eventf(
		cd,
		utils.GetEventsAnnotations(cd),
		"CertificateCreated",
		"Istio certificate '%s' is successfully created",
		GetCertName(cd.Name, cd.Namespace),
	)
}

func (cm *CertManager) sendUpdateEvent(cd *kcmv1beta1.ClusterDeployment) {
	record.Eventf(
		cd,
		utils.GetEventsAnnotations(cd),
		"CertificateUpdated",
		"Istio certificate '%s' is successfully updated",
		GetCertName(cd.Name, cd.Namespace),
	)
}

func (cm *CertManager) sendDeletionEvent(req ctrl.Request) {
	cd := utils.GetClusterDeploymentStub(req.Name, req.Namespace)
	record.Eventf(
		cd,
		nil,
		"CertificateDeleted",
		"Istio certificate '%s' is successfully deleted",
		GetCertName(cd.Name, cd.Namespace),
	)
}

func getDeprecatedCertName(name, namespace string) string {
	return fmt.Sprintf("%s-%s-%s-ca", istio.IstioReleaseName, namespace, name)
}

func GetCertName(clusterName, namespace string) string {
	name := fmt.Sprintf("%s-%s", namespace, clusterName)
	return hash.WithPrefix("istio-ca-certificate", name, hash.AdlerHash)
}

func GetCASecretName(clusterName, namespace string) string {
	name := fmt.Sprintf("%s-%s", namespace, clusterName)
	return hash.WithPrefix("istio-ca-secret", name, hash.AdlerHash)
}

func GetCAIssuerName(clusterName, namespace string) string {
	name := fmt.Sprintf("%s-%s", namespace, clusterName)
	return hash.WithPrefix("istio-ca-issuer", name, hash.AdlerHash)
}
