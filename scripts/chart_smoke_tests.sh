#!/usr/bin/env bash

set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

echo "Running chart smoke tests"

helm dependency update "charts/k0rdent-istio"
helm lint --strict "charts/k0rdent-istio"

# Utility manifests chart: only propagation.{enabled,data}; schema requires non-empty data when enabled.
helm lint --strict "charts/k0rdent-istio-propagation"

helm lint --strict "charts/k0rdent-istio-propagation" \
  --set propagation.enabled=true \
  --set-string propagation.data=$'apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: test'

if helm lint --strict "charts/k0rdent-istio-propagation" \
  --set propagation.enabled=true \
  --set propagation.data= >/dev/null 2>&1; then
  echo "Expected manifests chart lint to fail when propagation is enabled but data is empty"
  exit 1
fi

if helm template smoke "charts/k0rdent-istio-propagation" | grep -q '[^[:space:]]'; then
  echo "Expected default manifests render to be whitespace-only (propagation disabled)"
  exit 1
fi

ns_render="$(mktemp)"
gw_render="$(mktemp)"
prop_render="$(mktemp)"
main_render="$(mktemp)"

helm template smoke "charts/k0rdent-istio-propagation" \
  --set propagation.enabled=true \
  --set-string propagation.data=$'apiVersion: v1\nkind: Namespace\nmetadata:\n  name: istio-system\n  annotations:\n    helm.sh/resource-policy: keep\n  labels:\n    topology.istio.io/network: alpha-network' >"$ns_render"

grep -q -- "kind: Namespace" "$ns_render"
grep -q -- "name: istio-system" "$ns_render"
grep -q -- "topology.istio.io/network: alpha-network" "$ns_render"

helm template smoke "charts/k0rdent-istio-propagation" \
  --set propagation.enabled=true \
  --set-string propagation.data=$'apiVersion: networking.istio.io/v1\nkind: Gateway\nmetadata:\n  name: eastwest\n  namespace: istio-system\nspec:\n  servers:\n    - hosts:\n        - "*.edge-a.local"' >"$gw_render"

grep -q -- "kind: Gateway" "$gw_render"
grep -Fq -- "*.edge-a.local" "$gw_render"

helm template smoke "charts/k0rdent-istio-propagation" \
  --set propagation.enabled=true \
  --set-string propagation.data=$'apiVersion: v1\nkind: Secret\nmetadata:\n  name: copied' >"$prop_render"

grep -q -- "kind: Secret" "$prop_render"
grep -q -- "name: copied" "$prop_render"

helm template smoke "charts/k0rdent-istio" >"$main_render"
# if grep -q -- "localSourceRef:" "$main_render"; then
#   echo "Rendered k0rdent-istio chart still contains localSourceRef"
#   exit 1
# fi

grep -q -- "template: k0rdent-istio-propagation" "$main_render"

repo_render="$(helm template smoke "charts/k0rdent-istio" -s templates/gateway/helm-repo.yaml)"
grep -q -- "^  type: oci$" <<<"$repo_render"
grep -q -- "^  url: oci://ghcr.io/istio/release/charts$" <<<"$repo_render"

# Verify the root Certificate and Issuer use the correct Secrets with and without the operator.
check_root_secrets() {
  local operator_enabled="$1"
  local certificate_secret="$2"
  helm template smoke "charts/k0rdent-istio" -s templates/cert/root-ca.yaml \
    --set rootCA.enabled=true --set "operator.enabled=$operator_enabled" \
    --set rootCA.externalBundleProvided=true |
    awk -v expected="$certificate_secret" '
      /^kind: / { kind = $2 }
      /^  secretName: / && kind == "Certificate" {
        if ($2 != expected) exit 1
        certificate++
      }
      /^    secretName: / && kind == "Issuer" {
        if ($2 != "k0rdent-istio-root") exit 1
        issuer++
      }
      END { if (certificate != 1 || issuer != 1) exit 1 }
    '
}

check_root_secrets true k0rdent-istio-root-next
check_root_secrets false k0rdent-istio-root

# External or operator-disabled installations must choose discovery or supply the default bundle.
for settings in 'rootCA.enabled=false' 'operator.enabled=false'; do
  if error="$(helm template smoke "charts/k0rdent-istio" --set "$settings" 2>&1)"; then
    echo "Expected a missing root bundle configuration to fail for $settings"
    exit 1
  fi
  echo "$error" | grep -q -- "rootCA.externalBundleProvided=true"
  echo "$error" | grep -q -- "issuer root discovery"
done

helm template smoke "charts/k0rdent-istio" --set rootCA.enabled=false \
  --set-string 'cert-manager-istio-csr.app.tls.rootCAFile=' \
  -s charts/cert-manager-istio-csr/templates/deployment.yaml >"$main_render"
grep -q -- '"--root-ca-file="' "$main_render"

helm template smoke "charts/k0rdent-istio" --set rootCA.enabled=false \
  --set rootCA.externalBundleProvided=true \
  -s charts/cert-manager-istio-csr/templates/deployment.yaml >"$main_render"
grep -q -- '--root-ca-file=/etc/cert-manager/ca/root-cert.pem' "$main_render"

helm template smoke "charts/k0rdent-istio" --set rootCA.enabled=false \
  --set-string 'cert-manager-istio-csr.app.tls.rootCAFile=/custom/ca.pem' \
  -s charts/cert-manager-istio-csr/templates/deployment.yaml >"$main_render"
grep -q -- '--root-ca-file=/custom/ca.pem' "$main_render"

# Verify invalid CA lifetime combinations fail chart rendering with actionable diagnostics.
if helm template smoke "charts/k0rdent-istio" --set rootCA.renewBeforeHours=100 --set intermediateCA.durationHours=200 >/dev/null 2>&1; then
  echo "Expected k0rdent-istio render to fail when rootCA.renewBeforeHours <= intermediateCA.durationHours"
  exit 1
fi

if helm template smoke "charts/k0rdent-istio" --set intermediateCA.certificate=false --set intermediateCA.renewBeforeHours=3000 --set intermediateCA.durationHours=2160 >/dev/null 2>&1; then
  echo "Expected k0rdent-istio render to fail when intermediateCA.renewBeforeHours >= intermediateCA.durationHours"
  exit 1
fi

# Verify child-cluster MCS renders reload: true and propagates maxCertificateDuration without duplicate YAML keys.
mcs_render="$(mktemp)"
child_render="$(mktemp)"
helm template smoke "charts/k0rdent-istio" -n istio-system \
  --set 'cert-manager-istio-csr.app.server.maxCertificateDuration=2h' \
  -s templates/k0rdent/istio/mcs.yaml >"$mcs_render"

grep -q -- "reload: true" "$mcs_render"
awk '/values: \|/{flag=1; next} flag{sub(/^          /, ""); print}' "$mcs_render" \
  | sed 's/{{[^}]*}}/child-a/g' \
  | helm template child "charts/k0rdent-istio" -n istio-system -f - -s charts/cert-manager-istio-csr/templates/deployment.yaml >"$child_render"

grep -q -- "--max-client-certificate-duration=2h" "$child_render"
grep -q -- "--serving-certificate-duration=2h" "$child_render"
grep -q -- "--root-ca-file=/etc/cert-manager/ca/root-cert.pem" "$child_render"

# An external root configured for discovery must not force a missing bundle on members.
helm template smoke "charts/k0rdent-istio" -n istio-system \
  --set rootCA.enabled=false --set-string 'cert-manager-istio-csr.app.tls.rootCAFile=' \
  -s templates/k0rdent/istio/mcs.yaml >"$mcs_render"
awk '/values: \|/{flag=1; next} flag{sub(/^          /, ""); print}' "$mcs_render" \
  | sed 's/{{[^}]*}}/child-a/g' \
  | helm template child "charts/k0rdent-istio" -n istio-system -f - -s charts/cert-manager-istio-csr/templates/deployment.yaml >"$child_render"
grep -q -- '"--root-ca-file="' "$child_render"

# An explicitly supplied external bundle remains enabled on members.
helm template smoke "charts/k0rdent-istio" -n istio-system \
  --set rootCA.enabled=false --set rootCA.externalBundleProvided=true \
  -s templates/k0rdent/istio/mcs.yaml >"$mcs_render"
awk '/values: \|/{flag=1; next} flag{sub(/^          /, ""); print}' "$mcs_render" \
  | sed 's/{{[^}]*}}/child-a/g' \
  | helm template child "charts/k0rdent-istio" -n istio-system -f - -s charts/cert-manager-istio-csr/templates/deployment.yaml >"$child_render"
grep -q -- '--root-ca-file=/etc/cert-manager/ca/root-cert.pem' "$child_render"

# Supplying a bundle does not override an explicit choice of discovery.
helm template smoke "charts/k0rdent-istio" -n istio-system \
  --set rootCA.enabled=false --set rootCA.externalBundleProvided=true \
  --set-string 'cert-manager-istio-csr.app.tls.rootCAFile=' \
  -s templates/k0rdent/istio/mcs.yaml >"$mcs_render"
awk '/values: \|/{flag=1; next} flag{sub(/^          /, ""); print}' "$mcs_render" \
  | sed 's/{{[^}]*}}/child-a/g' \
  | helm template child "charts/k0rdent-istio" -n istio-system -f - -s charts/cert-manager-istio-csr/templates/deployment.yaml >"$child_render"
grep -q -- '"--root-ca-file="' "$child_render"

# With the values documented in docs/example.md, nothing may stay in istio-system when the release
# is installed in another namespace, on the management cluster or on the members.
helm template k0rdent-istio "charts/k0rdent-istio" -n custom-istio \
  --set global.caAddress=cert-manager-istio-csr.custom-istio.svc:443 \
  --set global.istioNamespace=custom-istio \
  --set cert-manager-istio-csr.app.istio.namespace=custom-istio \
  --set cert-manager-istio-csr.app.certmanager.namespace=custom-istio \
  --set cert-manager-istio-csr.app.controller.leaderElectionNamespace=custom-istio \
  --set 'cert-manager-istio-csr.app.tls.certificateDNSNames={cert-manager-istio-csr.custom-istio.svc}' >"$main_render"
grep -q -- '"--istio-namespace=custom-istio"' "$main_render"
grep -A1 -- "name: network-gateway" "$main_render" | grep -q -- "namespace: custom-istio"
if grep -n -- "istio-system" "$main_render"; then
  echo "Expected no istio-system references on the management cluster when installed in custom-istio"
  exit 1
fi

helm template smoke "charts/k0rdent-istio" -n custom-istio \
  -s templates/k0rdent/istio/mcs.yaml >"$mcs_render"
awk '/values: \|/{flag=1; next} flag{sub(/^          /, ""); print}' "$mcs_render" \
  | sed 's/{{[^}]*}}/child-a/g' \
  | helm template child "charts/k0rdent-istio" -n custom-istio -f - >"$child_render"
grep -q -- '"caAddress": "cert-manager-istio-csr.custom-istio.svc:443"' "$child_render"
if grep -n -- "istio-system" "$child_render"; then
  echo "Expected no istio-system references on member clusters when installed in custom-istio"
  exit 1
fi

# A namespace set explicitly on the Gateway resource is preserved.
helm template smoke "charts/k0rdent-istio" -n custom-istio \
  --set gateway.resource.metadata.namespace=gateway-ns \
  -s templates/gateway/mcs.yaml >"$mcs_render"
grep -q -- "^ *namespace: gateway-ns$" "$mcs_render"

rm -f "$ns_render" "$gw_render" "$prop_render" "$main_render" "$mcs_render" "$child_render"

echo "Chart smoke tests passed"
