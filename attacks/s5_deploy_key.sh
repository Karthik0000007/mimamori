#!/usr/bin/env bash
# S5: add a deploy key with write access to a sandbox repo.
# Expected alert: MIM-005. Usage: attacks/s5_deploy_key.sh <sandbox-repo>
# The key pair is made fresh in a temporary directory and never used. The key
# is deleted from GitHub after 30 seconds (or on any error), and the private
# key file is removed with the directory.
source "$(dirname "$0")/lib.sh"

command -v ssh-keygen >/dev/null || die "ssh-keygen not found (it ships with Git for Windows and OpenSSH)"
guard_repo "${1:-}"

TMP_DIR=$(mktemp -d) # set before anything else, so cleanup removes it
TITLE="mimamori-s5-$(date -u +%Y%m%d%H%M%S)"
# -N "" means no passphrase; -q hides the fingerprint art.
ssh-keygen -q -t ed25519 -N "" -C "$TITLE" -f "$TMP_DIR/key"
say "made a throwaway key pair in $TMP_DIR"

echo "S5 against $REPO: add deploy key $TITLE with write access"
# -F read_only=false sends a JSON boolean, not the string "false". On an
# error gh prints GitHub's message on stdout, so the ID is checked before
# cleanup is told to delete it.
id=$(gh api -X POST "repos/$REPO/keys" \
  -f title="$TITLE" -f key="$(cat "$TMP_DIR/key.pub")" -F read_only=false --jq .id 2>/dev/null) ||
  die "could not add the deploy key (are deploy keys enabled for the org? run scripts/setup-sandbox.sh)"
[[ "$id" =~ ^[0-9]+$ ]] || die "unexpected answer from GitHub: $id"
DELETE_KEY_ID="$id"
say "added deploy key $DELETE_KEY_ID"
wait_then_finish MIM-005
