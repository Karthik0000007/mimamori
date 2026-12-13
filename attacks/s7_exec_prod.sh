#!/usr/bin/env bash
# S7: open an interactive shell in a production pod with kubectl exec.
# Expected alert: MIM-007. Usage: attacks/s7_exec_prod.sh
# It runs one harmless command (it prints the terminal name) and exits, so
# there is nothing to clean up. It only talks to the local kind cluster
# "mimamori" created by scripts/k8s-up.sh.
set -euo pipefail

CLUSTER=mimamori
CONTEXT=kind-$CLUSTER
NODE=$CLUSTER-control-plane
die() { echo "error: $*" >&2; exit 1; }
say() { echo "  $*"; }

# Guard: the cluster must be the local kind cluster, never one from your
# kubeconfig that only happens to have the same name.
for t in kind kubectl docker; do command -v "$t" >/dev/null || die "$t not found"; done
kind get clusters 2>/dev/null | grep -qx "$CLUSTER" || die "kind cluster $CLUSTER not found; run scripts/k8s-up.sh"
server=$(kubectl config view -o jsonpath="{.clusters[?(@.name==\"$CONTEXT\")].cluster.server}")
[[ "$server" =~ ^https://127\.0\.0\.1: ]] || die "context $CONTEXT does not point at a local kind cluster: refusing to run"

MARK="mimamori-s7-$(date -u +%Y%m%d%H%M%S)"
CMD="tty; echo $MARK"
echo "S7 against $CONTEXT: interactive shell in namespace prod (pod of deploy/web)"
# Falco's rule needs a shell with a terminal, which kubectl exec -t only
# creates when its own input is a terminal.
if [ -t 0 ] && [ -t 1 ]; then
  # Git Bash's terminal is not a Windows console; winpty bridges the two.
  run=(kubectl --context "$CONTEXT" -n prod exec -it deploy/web -- sh -c "$CMD")
  if command -v winpty >/dev/null && [ -n "${MSYSTEM:-}" ]; then run=(winpty "${run[@]}"); fi
  "${run[@]}"
else
  # No terminal (for example inside scripts/measure.sh): run the same
  # kubectl exec -it from the kind node, where "script" gives it one.
  # It still goes through the API server's pods/exec, like a real user.
  docker exec "$NODE" script -qec \
    "kubectl --kubeconfig /etc/kubernetes/admin.conf -n prod exec -it deploy/web -- sh -c '$CMD'" /dev/null
fi
say "ran: sh -c '$CMD' with a terminal"
say "expected alert: MIM-007 (check Slack or: select rule_id, target from alerts)"
