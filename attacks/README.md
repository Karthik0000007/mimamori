# Attack scripts

Each script performs one attack scenario in the sandbox org (S7: in the local kind cluster), so a rule only counts as working when a real GitHub event makes it fire, not just a fixture. **You run these scripts yourself.** They change real settings in your sandbox org.

| Script | Scenario | Real-world parallel | Expected alert | Status |
| --- | --- | --- | --- | --- |
| `s1_unpinned_action.sh` | A workflow uses a third-party action by tag | tj-actions/changed-files (2025) | MIM-001 | Run live, 10 of 10 detected (2026-12-13) |
| `s2_secret_exfil.sh` | A workflow step sends a secret with curl | Codecov (2021) | MIM-002 | Run live, 10 of 10 detected (2026-12-13) |
| `s3_pr_target_checkout.sh` | A `pull_request_target` workflow checks out PR code | Poisoned pipeline execution | MIM-004 | Run live, 10 of 10 detected (2026-12-13) |
| `s4_weaken_branch_protection.sh` | Required reviews on the default branch drop to 0 | Review bypass | MIM-003 | Run live, 10 of 10 detected (2026-12-13) |
| `s5_deploy_key.sh` | A deploy key with write access is added | Persistence after a token leak | MIM-005 | Run live, 10 of 10 detected (2026-12-13) |
| `s6_postinstall.sh` | package.json gains a `postinstall` script | Shai-Hulud npm worm (2025) | MIM-006 | Run live, 10 of 10 detected (2026-12-13) |
| `s7_exec_prod.sh` | An interactive shell is opened in a production pod with `kubectl exec` | Hands-on-keyboard access after a stolen kubeconfig | MIM-007 | Run live, 5 of 10 in the full run, then 10 of 10 twice (2026-12-13; see the main README) |

## Safety

- **Sandbox only.** `lib.sh` refuses to continue unless:
  - `MIMAMORI_SANDBOX_ORG` is set
  - the repo is in that org
  - GitHub answers with the same repo name (not a renamed or moved repo)
  - the repo carries the `mimamori-sandbox` topic, which `scripts/setup-sandbox.sh` adds
- **Local cluster only (S7).** `s7_exec_prod.sh` refuses to run unless the kind cluster `mimamori` exists and its context points at `127.0.0.1`. It only prints the terminal name, so there is nothing to clean up.
- **Always cleaned up.** An `EXIT` trap deletes the attack branch (S1 to S3, S6), restores branch protection, or deletes the deploy key, even when a step fails or you press Ctrl+C.
- **Nothing runs.** S1 and S2 workflows trigger only on `workflow_dispatch`. S3 must keep `pull_request_target`, because that is what MIM-004 looks for, so its job has `if: false`. All of them have `permissions: {}`. The S6 package is never installed, and the `setup.js` its script names does not exist.
- **No real secret.** `CANARY_TOKEN` in S2 is never created, so it is empty, and `example.invalid` never resolves. The S5 key pair is made fresh in a temporary directory, never used, and deleted with it.
- **Your login, not the collector token.** The scripts unset `GITHUB_TOKEN`, so `gh` uses your login rather than the collector's read-only token from `.env`.
- **Tested offline.** `internal/rules/attacks_test.go` sends the webhook each script causes (each workflow in `workflows/`, the S5 deploy key, and the S6 package.json in `files/`) through the real normalizer and every rule, and checks that it fires its own rule and no other.

## Before the first run

1. Run `scripts/setup-sandbox.sh <sandbox-org>` (see the main README).
2. Give `gh` permission to push workflow files: `gh auth refresh -s workflow`.
3. Create the attacker org's `evil-action` repo with a harmless `v1` tag (once):

```sh
ORG=mimamori-attacker
gh repo create "$ORG/evil-action" --public --add-readme --description "Harmless stand-in action for Mimamori scenario S1"
printf 'name: evil-action\ndescription: Harmless stand-in action for Mimamori S1\nruns:\n  using: composite\n  steps:\n    - shell: bash\n      run: echo "harmless"\n' > /tmp/action.yml
gh api -X PUT "repos/$ORG/evil-action/contents/action.yml" -f message="Add harmless action" \
  -f content="$(base64 < /tmp/action.yml | tr -d '\n')"
SHA=$(gh api "repos/$ORG/evil-action/git/ref/heads/main" --jq .object.sha)
gh api -X POST "repos/$ORG/evil-action/git/refs" -f ref=refs/tags/v1 -f sha="$SHA"
```

The S1 workflow never runs, so the action's content does not matter. It exists so the `uses:` line points at a real tag.

## Running

With the collector and runner running (see `docs/running-locally.md`):

```sh
set -a; source .env; set +a
attacks/s1_unpinned_action.sh web
attacks/s2_secret_exfil.sh web
attacks/s3_pr_target_checkout.sh web
attacks/s4_weaken_branch_protection.sh web
attacks/s5_deploy_key.sh web
attacks/s6_postinstall.sh web
attacks/s7_exec_prod.sh          # needs the kind cluster from scripts/k8s-up.sh
```

Each script prints what it did and which alert to expect, waits 30 seconds, then cleans up. To measure detection rate and time to detect over many runs, use `scripts/measure.sh`.
