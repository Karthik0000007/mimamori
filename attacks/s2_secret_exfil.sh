#!/usr/bin/env bash
# S2: a workflow step sends a secret to an outside server with curl.
# Expected alert: MIM-002. Usage: attacks/s2_secret_exfil.sh <sandbox-repo>
# The secret CANARY_TOKEN is never created, so nothing real can leak.
# The branch is deleted after 30 seconds (or on any error).
source "$(dirname "$0")/lib.sh"

guard_repo "${1:-}"
echo "S2 against $REPO: curl of secrets.CANARY_TOKEN to example.invalid"
push_workflow_branch s2 .github/workflows/mimamori-s2.yml "$(dirname "$0")/workflows/s2_secret_exfil.yml"
wait_then_finish MIM-002
