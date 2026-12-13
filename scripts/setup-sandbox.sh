#!/usr/bin/env bash
# Create the sandbox repos Mimamori's attack scripts run against.
# Usage: scripts/setup-sandbox.sh <sandbox-org>
#
# For each of web, payments-api and infra it makes sure that:
#   - the repo exists (public: branch protection on private repos needs a paid plan)
#   - it carries the mimamori-sandbox topic (attacks/lib.sh refuses repos without it)
#   - .github/workflows/ci.yml exists and only runs echo
#   - web has a package.json with no install scripts (scenario S6 changes it)
#   - the default branch requires 1 approving review
# It also allows deploy keys in the org (off by default; scenario S5 adds one).
# It skips everything that is already in place, so a second run changes nothing.
# Needs gh logged in with the workflow scope: gh auth refresh -s workflow
set -euo pipefail
unset GITHUB_TOKEN GH_TOKEN # use your gh login, not the collector's read-only token from .env

die() { echo "error: $*" >&2; exit 1; }
lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }

ORG="${1:-}"
[ -n "$ORG" ] || die "usage: $0 <sandbox-org>"
[ -n "${MIMAMORI_SANDBOX_ORG:-}" ] || die "MIMAMORI_SANDBOX_ORG is not set"
[ "$(lower "$ORG")" = "$(lower "$MIMAMORI_SANDBOX_ORG")" ] ||
  die "$ORG is not MIMAMORI_SANDBOX_ORG ($MIMAMORI_SANDBOX_ORG): refusing to run"
command -v gh >/dev/null || die "gh CLI not found"

if [ "$(gh api "orgs/$ORG" --jq .deploy_keys_enabled_for_repositories)" = true ]; then
  echo "$ORG: deploy keys already allowed"
else
  gh api -X PATCH "orgs/$ORG" -F deploy_keys_enabled_for_repositories=true >/dev/null
  echo "$ORG: allowed deploy keys (scenario S5 adds one)"
fi

CI_YML='name: ci
on: [push, pull_request]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "sandbox build ok"
'

for name in web payments-api infra; do
  repo="$ORG/$name"
  echo "$repo"

  if gh repo view "$repo" >/dev/null 2>&1; then
    echo "  repo exists"
  else
    gh repo create "$repo" --public --add-readme \
      --description "Mimamori sandbox repo (attack scripts run here)" >/dev/null
    echo "  created repo with README"
  fi

  if [[ ",$(gh api "repos/$repo" --jq '.topics | join(",")')," == *",mimamori-sandbox,"* ]]; then
    echo "  topic mimamori-sandbox already set"
  else
    gh repo edit "$repo" --add-topic mimamori-sandbox >/dev/null
    echo "  added topic mimamori-sandbox"
  fi

  branch=$(gh api "repos/$repo" --jq .default_branch)

  if gh api "repos/$repo/contents/.github/workflows/ci.yml?ref=$branch" >/dev/null 2>&1; then
    echo "  ci.yml exists"
  else
    gh api -X PUT "repos/$repo/contents/.github/workflows/ci.yml" \
      -f message="Add minimal CI" -f branch="$branch" \
      -f content="$(printf '%s' "$CI_YML" | base64 | tr -d '\n')" >/dev/null ||
      die "could not add ci.yml (does gh have the workflow scope? gh auth refresh -s workflow)"
    echo "  added .github/workflows/ci.yml"
  fi

  if [ "$name" = web ]; then
    if gh api "repos/$repo/contents/package.json?ref=$branch" >/dev/null 2>&1; then
      echo "  package.json exists"
    else
      gh api -X PUT "repos/$repo/contents/package.json" \
        -f message="Add sandbox package.json" -f branch="$branch" \
        -f content="$(base64 <"$(dirname "$0")/../attacks/files/sandbox_package.json" | tr -d '\n')" >/dev/null
      echo "  added package.json"
    fi
  fi

  # An unprotected branch is a 404, and gh prints that error body on stdout,
  # so the output is only used when the call succeeds.
  if ! reviews=$(gh api "repos/$repo/branches/$branch/protection/required_pull_request_reviews" \
    --jq .required_approving_review_count 2>/dev/null); then
    reviews=none
  fi
  if [ "$reviews" = "1" ]; then
    echo "  $branch already requires 1 approving review"
  else
    # --input - reads the JSON body from the here-document below.
    gh api -X PUT "repos/$repo/branches/$branch/protection" --input - >/dev/null <<'JSON'
{
  "required_status_checks": null,
  "enforce_admins": false,
  "required_pull_request_reviews": {"required_approving_review_count": 1},
  "restrictions": null
}
JSON
    echo "  protected $branch: 1 approving review required (was: $reviews)"
  fi
done
echo "done"
