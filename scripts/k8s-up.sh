#!/usr/bin/env bash
# Create the local Kubernetes cluster for scenario S7 and install Falco.
# Usage: scripts/k8s-up.sh   (needs Docker, kind, kubectl and helm)
#
# It makes a kind cluster "mimamori" with nginx in namespaces prod and dev,
# and installs Falco with falcosidekick. falcosidekick posts every Falco
# alert to the collector's /webhook/falco with MIMAMORI_FALCO_TOKEN. Start the
# collector with the same token. Running it again changes nothing.
set -euo pipefail
cd "$(dirname "$0")/.."

FALCO_CHART_VERSION=9.2.2 # falcosecurity/falco chart, Falco 0.45.2
CONTEXT=kind-mimamori

die() { echo "error: $*" >&2; exit 1; }
for t in docker kind kubectl helm; do
  command -v "$t" >/dev/null || die "$t not found"
done
TOKEN="${MIMAMORI_FALCO_TOKEN:-}"
[ "${#TOKEN}" -ge 32 ] || die "set MIMAMORI_FALCO_TOKEN (32+ characters, e.g. openssl rand -hex 32) in .env"
# The token goes into a Helm value split on commas, so allow only safe characters.
[[ "$TOKEN" =~ ^[A-Za-z0-9_-]+$ ]] || die "MIMAMORI_FALCO_TOKEN may contain only letters, digits, _ and -"

if kind get clusters | grep -qx mimamori; then
  echo "cluster mimamori exists"
else
  kind create cluster --config deploy/kind/cluster.yaml
fi
# Every kubectl and helm call names the context, so nothing touches another cluster.
kubectl --context "$CONTEXT" apply -f deploy/kind/workloads.yaml
kubectl --context "$CONTEXT" -n prod rollout status deploy/web --timeout=180s
kubectl --context "$CONTEXT" -n dev rollout status deploy/web --timeout=180s

helm repo add falcosecurity https://falcosecurity.github.io/charts >/dev/null 2>&1 || true
helm repo update falcosecurity >/dev/null
# --set-string keeps the header a string; the token is not written to any file.
helm upgrade --install falco falcosecurity/falco --kube-context "$CONTEXT" \
  --version "$FALCO_CHART_VERSION" --namespace falco --create-namespace \
  -f deploy/kind/falco-values.yaml \
  --set-string "falcosidekick.config.webhook.customHeaders=Authorization:Bearer $TOKEN" \
  --wait --timeout 10m
kubectl --context "$CONTEXT" -n falco get pods
echo "done: try  kubectl --context $CONTEXT -n prod exec deploy/web -- sh -c 'echo hi'"
