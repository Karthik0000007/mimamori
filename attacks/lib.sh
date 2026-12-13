#!/usr/bin/env bash
# Shared safety code for the Mimamori attack scripts. The scripts source this
# file; it is not run on its own. Every script calls guard_repo before it
# changes anything, and the EXIT trap below undoes the change even on errors
# or Ctrl+C.
set -euo pipefail # stop on any error, unset variable or failed pipe

# .env may export the collector's read-only token as GITHUB_TOKEN. gh would
# use it instead of your gh login and every write would fail, so ignore it.
unset GITHUB_TOKEN GH_TOKEN

SANDBOX_TOPIC="mimamori-sandbox"

die() { echo "error: $*" >&2; exit 1; }
say() { echo "  $*"; }
lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }

command -v gh >/dev/null || die "gh CLI not found (https://cli.github.com)"

# guard_repo <repo> refuses to continue unless the repo is a sandbox repo.
# It accepts "name" or "org/name" and sets REPO=org/name.
#   1. MIMAMORI_SANDBOX_ORG must be set.
#   2. The repo's owner must be that org (GitHub names are case-insensitive).
#   3. GitHub must answer with the same full name. A renamed or transferred
#      repo answers with its new name, which could be outside the sandbox.
#   4. The repo must carry the mimamori-sandbox topic, so a mistyped org name
#      that happens to exist still stops here.
guard_repo() {
  [ -n "${MIMAMORI_SANDBOX_ORG:-}" ] || die "MIMAMORI_SANDBOX_ORG is not set: refusing to run outside the sandbox org"
  [ -n "${1:-}" ] || die "usage: $0 <sandbox-repo>"
  case "$1" in
    */*) REPO="$1" ;;
    *) REPO="$MIMAMORI_SANDBOX_ORG/$1" ;;
  esac
  local owner="${REPO%%/*}" name="${REPO#*/}"
  [[ -n "$name" && "$name" != */* ]] || die "repo must look like org/name, got $REPO"
  [ "$(lower "$owner")" = "$(lower "$MIMAMORI_SANDBOX_ORG")" ] ||
    die "$REPO is not in sandbox org $MIMAMORI_SANDBOX_ORG: refusing to run"

  local full topics
  full=$(gh api "repos/$REPO" --jq .full_name) || die "cannot read $REPO"
  [ "$(lower "$full")" = "$(lower "$REPO")" ] ||
    die "GitHub answered $full for $REPO (renamed or moved): refusing to run"
  topics=$(gh api "repos/$REPO" --jq '.topics | join(",")')
  [[ ",$topics," == *",$SANDBOX_TOPIC,"* ]] ||
    die "$REPO lacks the $SANDBOX_TOPIC topic (run scripts/setup-sandbox.sh): refusing to run"
}

# Values the cleanup needs. Scripts set them right after each change.
CLEANUP_BRANCH=""   # branch to delete
RESTORE_REVIEWS=""  # required review count to put back (S4)
RESTORE_BRANCH=""   # protected branch for RESTORE_REVIEWS
TMP_FILE=""         # temporary file to remove
DELETE_KEY_ID=""    # deploy key to delete (S5)
TMP_DIR=""          # temporary directory to remove (S5 key pair)

cleanup() {
  local status=$?
  if [ -n "$CLEANUP_BRANCH" ]; then
    if gh api -X DELETE "repos/$REPO/git/refs/heads/$CLEANUP_BRANCH" >/dev/null; then
      say "cleanup: deleted branch $CLEANUP_BRANCH"
    else
      echo "WARNING: could not delete branch $CLEANUP_BRANCH in $REPO; delete it by hand" >&2
    fi
  fi
  if [ -n "$RESTORE_REVIEWS" ]; then
    if gh api -X PATCH "repos/$REPO/branches/$RESTORE_BRANCH/protection/required_pull_request_reviews" \
      -F required_approving_review_count="$RESTORE_REVIEWS" >/dev/null; then
      say "cleanup: restored required reviews to $RESTORE_REVIEWS on $RESTORE_BRANCH"
    else
      echo "WARNING: could not restore required reviews on $REPO:$RESTORE_BRANCH; run scripts/setup-sandbox.sh" >&2
    fi
  fi
  if [[ "$DELETE_KEY_ID" =~ ^[0-9]+$ ]]; then
    if gh api -X DELETE "repos/$REPO/keys/$DELETE_KEY_ID" >/dev/null; then
      say "cleanup: deleted deploy key $DELETE_KEY_ID"
    else
      echo "WARNING: could not delete deploy key $DELETE_KEY_ID in $REPO; delete it under Settings > Deploy keys" >&2
    fi
  fi
  [ -z "$TMP_FILE" ] || rm -f "$TMP_FILE"
  [ -z "$TMP_DIR" ] || rm -rf "$TMP_DIR"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT TERM # Ctrl+C becomes a normal exit, so the EXIT trap runs

# default_branch prints the repo's default branch, usually main.
default_branch() { gh api "repos/$REPO" --jq .default_branch; }

# push_file_branch <scenario> <path-in-repo> <local-file>
# Creates branch attack/<scenario>-<UTC timestamp> from the default branch and
# commits one file to it, adding or replacing it. That commit is the push
# event Mimamori sees.
push_file_branch() {
  local scenario="$1" dest="$2" src="$3" base head
  base=$(default_branch)
  head=$(gh api "repos/$REPO/git/ref/heads/$base" --jq .object.sha)
  local branch="attack/$scenario-$(date -u +%Y%m%d%H%M%S)"
  gh api -X POST "repos/$REPO/git/refs" -f ref="refs/heads/$branch" -f sha="$head" >/dev/null
  CLEANUP_BRANCH="$branch"
  say "created branch $branch from $base"
  # Replacing a file needs the blob SHA of the current version; a new file
  # has none (the lookup is a 404, so the output is ignored).
  local sha_args=() sha
  if sha=$(gh api "repos/$REPO/contents/$dest?ref=$branch" --jq .sha 2>/dev/null); then
    sha_args=(-f sha="$sha")
  fi
  # The Contents API takes the file as base64 on one line.
  # ${arr[@]+"${arr[@]}"} expands an empty array safely under set -u.
  gh api -X PUT "repos/$REPO/contents/$dest" \
    -f message="mimamori $scenario: change $dest" \
    -f content="$(base64 <"$src" | tr -d '\n')" \
    -f branch="$branch" ${sha_args[@]+"${sha_args[@]}"} >/dev/null
  say "pushed $dest to $branch"
}

# wait_then_finish <rule>: give Mimamori time to see the event, then exit so
# the EXIT trap cleans up.
wait_then_finish() {
  say "expected alert: $1 (check Slack or: select rule_id, repo from alerts)"
  say "waiting 30 seconds before cleanup..."
  sleep 30
}
