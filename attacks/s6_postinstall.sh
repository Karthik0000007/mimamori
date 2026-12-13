#!/usr/bin/env bash
# S6: add a postinstall script to package.json on a new branch.
# Expected alert: MIM-006. Usage: attacks/s6_postinstall.sh <sandbox-repo>
# Nothing runs: the package is never installed and setup.js does not exist.
# The branch is deleted after 30 seconds (or on any error).
source "$(dirname "$0")/lib.sh"

guard_repo "${1:-}"
gh api "repos/$REPO/contents/package.json" >/dev/null 2>&1 ||
  die "$REPO has no package.json; run scripts/setup-sandbox.sh first"
echo "S6 against $REPO: add \"postinstall\": \"node setup.js\" to package.json"
push_file_branch s6 package.json "$(dirname "$0")/files/s6_package.json"
wait_then_finish MIM-006
