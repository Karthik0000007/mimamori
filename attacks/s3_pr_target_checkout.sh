#!/usr/bin/env bash
# S3: a pull_request_target workflow checks out untrusted PR code.
# Expected alert: MIM-004. Usage: attacks/s3_pr_target_checkout.sh <sandbox-repo>
# The job has `if: false`, so it never runs (see the comment in the workflow).
# The branch is deleted after 30 seconds (or on any error).
source "$(dirname "$0")/lib.sh"

guard_repo "${1:-}"
echo "S3 against $REPO: pull_request_target with checkout of the PR head"
push_workflow_branch s3 .github/workflows/mimamori-s3.yml "$(dirname "$0")/workflows/s3_pr_target_checkout.yml"
wait_then_finish MIM-004
