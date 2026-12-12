#!/usr/bin/env bash
# S4: lower the required approving reviews on the default branch to 0.
# Expected alert: MIM-003. Usage: attacks/s4_weaken_branch_protection.sh <sandbox-repo>
# The original review count is restored after 30 seconds (or on any error).
# Restoring raises the count again, which MIM-003 correctly does not alert on.
source "$(dirname "$0")/lib.sh"

guard_repo "${1:-}"
BRANCH=$(default_branch)
ENDPOINT="repos/$REPO/branches/$BRANCH/protection/required_pull_request_reviews"
ORIG=$(gh api "$ENDPOINT" --jq .required_approving_review_count 2>/dev/null) ||
  die "$REPO:$BRANCH has no required reviews; run scripts/setup-sandbox.sh first"
[ "$ORIG" -gt 0 ] || die "$REPO:$BRANCH already requires 0 reviews; run scripts/setup-sandbox.sh first"

echo "S4 against $REPO: required reviews on $BRANCH $ORIG -> 0"
# Set the restore values BEFORE the change, so a failure halfway still restores.
RESTORE_BRANCH="$BRANCH"
RESTORE_REVIEWS="$ORIG"
gh api -X PATCH "$ENDPOINT" -F required_approving_review_count=0 >/dev/null # -F sends a number, not a string
say "lowered required reviews to 0"
wait_then_finish MIM-003
