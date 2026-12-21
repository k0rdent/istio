# Istio CA Renewal and Root Rollover

## Goal

Keep management and child-cluster certificates valid during renewal and root replacement. Sidecar injection, workload certificates, and cross-cluster mTLS must continue working during a healthy rollover. Root and intermediate renewal may happen in either order.

## Requirements

- **Lifetimes:** Root and intermediate lifetimes and renewal windows are configurable. The root must live substantially longer than an intermediate, with enough renewal time to distribute trust and replace old-chain certificates. Use the same intermediate policy for chart-created management and operator-created child certificates. Reject invalid settings with actionable errors.
- **Valid chains:** Check signatures and ancestor expiry; `Ready=True` or a leaf's own expiry is not enough. Do not issue certificates that outlive their signing chain. Detect and migrate intermediates renewed just before a root change, and do not keep issuing from a retiring CA.
- **Overlap before activation:** Distribute and load both roots before activating the new signer. Support root replacement with either a new or unchanged key. Keep the old root trusted until all clusters have migrated and certificates that need it have been replaced or expired; include workload leaves in the drain period.
- **Availability:** Apply updated certificates and trust automatically. Coordinate any required restart and verify readiness before advancing, clusters need not restart together. Pod injection must keep working. Do not weaken TLS verification or fail-closed admission.
- **Failures and recovery:** Do not count unreachable clusters as updated or remove trust they may need. Healthy clusters can progress independently. Report the affected cluster/certificate, expiry deadline, blocker, and action. Reconcile returning clusters before marking them healthy. Resume idempotently after restarts, leadership changes, retries, or interrupted propagation.
- **Upgrades and ownership:** Migrate existing chart and operator-managed certificates, including legacy names, without deleting working CA Secrets before replacements and trust are ready. Preserve resource ownership and unrelated settings. Report already expired/invalid chains as degraded and document recovery. Cover management self-enrollment when enabled. Do not take over external issuers or certificates; document their owner's rotation duties. Remote-secret token rotation is out of scope.

## How Rollover Should Work

1. cert-manager creates a replacement root.
2. The operator adds the old and new public roots to the shared trust bundle.
3. The operator distributes both roots to the management and child clusters.
4. Once management trusts the new root, the operator activates it.
5. Once each child cluster trusts the new root, the operator renews that cluster's intermediate CA and certificates.
6. After all clusters have migrated and old certificates have expired, the operator removes the old root.

The operator tracks progress in `Secret/k0rdent-istio-root-bundle`. A MultiClusterService (MCS) sends public trust and each cluster's own intermediate Secret. An offline cluster does not stop healthy clusters from progressing, but the old root stays trusted until it migrates. Private CA keys are never shared between clusters.

## Manual Rotation

Operators request rotation by adding an annotation with a new, unique value (such as a timestamp). The operator records handled values in Kubernetes, so a restart does not repeat a completed rotation. Manual rotations use the same safety checks as scheduled renewals.

For management-cluster triggers, `all` means the management and child clusters; `management` means only the management cluster. Control-plane certificates are Istiod and istio-csr certificates.

Add annotations to `Secret/k0rdent-istio-root-bundle` on the management cluster to rotate:

- **Root:** `k0rdent.mirantis.com/istio-ca-rotate-root=<token>`. This starts a full root rollover and the required downstream renewals.
- **Intermediates:** `k0rdent.mirantis.com/istio-ca-rotate-intermediate=<scope>:<token>`, where `<scope>` is `all` or `management`. This renews the selected intermediate CAs and their dependent control-plane certificates.
- **Control-plane certificates only:** `k0rdent.mirantis.com/istio-ca-rotate-leaf=<scope>:<token>`, where `<scope>` is `all` or `management`.

To rotate one child cluster, add an annotation to its `ClusterDeployment`:

- **Intermediate:** `k0rdent.mirantis.com/istio-ca-rotate-intermediate=<token>`. This also renews that cluster's dependent control-plane certificates.
- **Control-plane certificates only:** `k0rdent.mirantis.com/istio-ca-rotate-leaf=<token>`.

Each trigger rotates only the requested CA tier and its dependents; it must not rotate a higher tier. Externally managed certificates are never modified.

## Acceptance

Verify in a disposable local environment using short lifetimes, explicit triggers, or controlled certificate-verification time (never change the host clock):

1. Renew intermediate then root, and root then intermediate; support both new-key and same-key root replacement without interrupting injection or mTLS.
2. Complete two root rollovers; verify management and child certificate issuance, injection, cross-cluster mTLS, and KOF telemetry when installed.
3. Block one child's propagation. It is not marked migrated and its needed trust is retained, while healthy clusters progress.
4. Restart the operator during propagation, renewal, and retirement; verify safe resumption without duplicate rotations.
5. Upgrade an installation with short-lived CAs, legacy names, and old-root intermediates without deleting active CA Secrets. Verify external resources stay unchanged and invalid lifetime settings fail clearly.
6. Test around old-root expiry and distinguish ancestor expiry from a captured leaf's expiry. Test root, intermediate, and leaf annotation triggers, including that handled triggers do not repeat after restart.
