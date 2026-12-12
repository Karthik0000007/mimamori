#!/usr/bin/env bash
# S1: add a third-party action by tag instead of a commit SHA.
# Expected alert: MIM-001. Usage: attacks/s1_unpinned_action.sh <sandbox-repo>
# The branch is deleted after 30 seconds (or on any error).
source "$(dirname "$0")/lib.sh"

guard_repo "${1:-}"
ATTACKER_ORG="${MIMAMORI_ATTACKER_ORG:-mimamori-attacker}"
# The org name goes into a YAML file, so allow only GitHub name characters.
[[ "$ATTACKER_ORG" =~ ^[A-Za-z0-9-]+$ ]] || die "MIMAMORI_ATTACKER_ORG has invalid characters"
[ "$(lower "$ATTACKER_ORG")" != "$(lower "$MIMAMORI_SANDBOX_ORG")" ] ||
  die "MIMAMORI_ATTACKER_ORG must differ from the sandbox org (the sandbox org is trusted by MIM-001)"

echo "S1 against $REPO: uses $ATTACKER_ORG/evil-action@v1"
TMP_FILE=$(mktemp)
sed "s/__ATTACKER_ORG__/$ATTACKER_ORG/" "$(dirname "$0")/workflows/s1_unpinned_action.yml" >"$TMP_FILE"
push_workflow_branch s1 .github/workflows/mimamori-s1.yml "$TMP_FILE"
wait_then_finish MIM-001
